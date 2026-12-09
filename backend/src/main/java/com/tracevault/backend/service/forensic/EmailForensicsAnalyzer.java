package com.tracevault.backend.service.forensic;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Date;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.springframework.stereotype.Component;

import com.tracevault.backend.enms.EmailLinkVerdict;
import com.tracevault.backend.enms.EmailSignatureResult;
import com.tracevault.backend.enms.FindingModule;
import com.tracevault.backend.enms.FindingSeverity;
import com.tracevault.backend.enms.SpfResult;
import com.tracevault.backend.service.forensic.ForensicModels.DetectedFinding;
import com.tracevault.backend.service.forensic.ForensicModels.EmailAnalysisResult;
import com.tracevault.backend.service.forensic.ForensicModels.ExtractedEmailLink;
import com.tracevault.backend.service.forensic.ForensicModels.ExtractedMetadata;

import jakarta.mail.Address;
import jakarta.mail.BodyPart;
import jakarta.mail.Header;
import jakarta.mail.MessagingException;
import jakarta.mail.Multipart;
import jakarta.mail.Part;
import jakarta.mail.Session;
import jakarta.mail.internet.InternetAddress;
import jakarta.mail.internet.MimeMessage;

/**
 * Parses RFC 5322 (.eml) artifacts in read-only mode to inspect headers, routing hops,
 * SPF/DKIM/DMARC authentication results, embedded URLs, and attachments.
 */
@Component
public class EmailForensicsAnalyzer {

    private static final Pattern URL_PATTERN = Pattern.compile(
            "(https?://[\\w\\-._~:/?#\\[\\]@!$&'()*+,;=%]{4,})",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern ANCHOR_PATTERN = Pattern.compile(
            "<a\\s+[^>]*href\\s*=\\s*[\"']([^\"']+)[\"'][^>]*>(.*?)</a>",
            Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
    private static final Pattern IP_HOST_PATTERN = Pattern.compile("^\\d{1,3}(\\.\\d{1,3}){3}$");
    private static final Pattern EMAIL_IN_TEXT = Pattern.compile("[\\w.+-]+@([\\w-]+\\.[\\w.-]+)");

    private static final Set<String> SUSPICIOUS_TLDS = Set.of(
            "xyz", "top", "tk", "ml", "ga", "cf", "gq", "zip", "mov", "ru", "cn", "click", "work", "loan", "buzz", "support");
    private static final Set<String> SHORTENERS = Set.of(
            "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "rb.gy", "cutt.ly");
    private static final Set<String> DANGEROUS_EXTS = Set.of(
            "exe", "scr", "bat", "cmd", "ps1", "vbs", "js", "jse", "hta", "jar", "msi", "iso", "img", "lnk", "docm", "xlsm");
    private static final List<String> PHISH_PATH_KEYWORDS = List.of(
            "login", "signin", "verify", "account", "update", "secure", "password", "wallet", "billing", "invoice", "confirm", "auth");

    public EmailAnalysisResult analyze(Path filePath) {
        List<DetectedFinding> findings = new ArrayList<>();
        List<ExtractedMetadata> extraMetadata = new ArrayList<>();
        List<String> receivedHops = new ArrayList<>();
        Map<String, ExtractedEmailLink> linksByUrl = new LinkedHashMap<>();
        int risk = 0;
        int checks = 0;

        String fromDisplayName = null;
        String fromAddress = null;
        String replyTo = null;
        String returnPath = null;
        String subject = null;
        OffsetDateTime sentAt = null;
        SpfResult spf = SpfResult.NONE;
        EmailSignatureResult dkim = EmailSignatureResult.NONE;
        EmailSignatureResult dmarc = EmailSignatureResult.NONE;

        try (InputStream in = Files.newInputStream(filePath)) {
            Session session = Session.getInstance(new Properties());
            MimeMessage msg = new MimeMessage(session, in);

            // Sender / From
            Address[] froms = msg.getFrom();
            if (froms != null && froms.length > 0 && froms[0] instanceof InternetAddress ia) {
                fromDisplayName = truncate(ia.getPersonal(), 255);
                fromAddress = truncate(ia.getAddress(), 320);
            } else if (froms != null && froms.length > 0) {
                fromAddress = truncate(froms[0].toString(), 320);
            }

            // Reply-To
            Address[] replyTos = msg.getReplyTo();
            if (replyTos != null && replyTos.length > 0 && replyTos[0] instanceof InternetAddress ia) {
                replyTo = truncate(ia.getAddress(), 320);
            }

            // Return-Path
            String[] returnPaths = msg.getHeader("Return-Path");
            if (returnPaths != null && returnPaths.length > 0) {
                returnPath = stripAngleBrackets(returnPaths[0]);
                extraMetadata.add(new ExtractedMetadata("Return-Path", returnPath, false));
            }

            subject = truncate(msg.getSubject(), 998);
            Date sentDate = msg.getSentDate();
            if (sentDate != null) {
                sentAt = sentDate.toInstant().atOffset(ZoneOffset.ofHours(9));
            }

            String[] messageIds = msg.getHeader("Message-ID");
            if (messageIds != null && messageIds.length > 0) {
                extraMetadata.add(new ExtractedMetadata("Message-ID", messageIds[0].trim(), false));
            }
            String[] xMailer = msg.getHeader("X-Mailer");
            if (xMailer != null && xMailer.length > 0) {
                extraMetadata.add(new ExtractedMetadata("X-Mailer", xMailer[0].trim(), false));
            }

            // Collect Received hops & auth headers
            StringBuilder authHeaders = new StringBuilder();
            Enumeration<Header> allHeaders = msg.getAllHeaders();
            while (allHeaders.hasMoreElements()) {
                Header h = allHeaders.nextElement();
                String name = h.getName().toLowerCase(Locale.ROOT);
                if ("received".equals(name)) {
                    receivedHops.add(h.getValue().replaceAll("\\s+", " ").trim());
                } else if ("authentication-results".equals(name) || "arc-authentication-results".equals(name)
                        || "received-spf".equals(name)) {
                    authHeaders.append(h.getName()).append(": ").append(h.getValue()).append('\n');
                }
            }
            extraMetadata.add(new ExtractedMetadata("Received Hops", String.valueOf(receivedHops.size()), receivedHops.isEmpty()));
            checks++;

            // SPF / DKIM / DMARC evaluation
            String authText = authHeaders.toString().toLowerCase(Locale.ROOT);
            spf = parseSpf(authText);
            dkim = parseSignature(authText, "dkim");
            dmarc = parseSignature(authText, "dmarc");
            extraMetadata.add(new ExtractedMetadata("SPF Result", spf.name(), spf == SpfResult.FAIL || spf == SpfResult.SOFTFAIL));
            extraMetadata.add(new ExtractedMetadata("DKIM Result", dkim.name(), dkim == EmailSignatureResult.FAIL));
            extraMetadata.add(new ExtractedMetadata("DMARC Result", dmarc.name(), dmarc == EmailSignatureResult.FAIL));
            checks += 3;

            if (spf == SpfResult.FAIL) {
                risk += 30;
                findings.add(new DetectedFinding(
                        FindingSeverity.HIGH,
                        "SPF authentication failed",
                        "The sending server failed SPF verification for the sender domain, a strong indicator of email spoofing.",
                        FindingModule.EMAIL_FORENSICS,
                        "SPF=FAIL"));
            } else if (spf == SpfResult.SOFTFAIL) {
                risk += 15;
                findings.add(new DetectedFinding(
                        FindingSeverity.MEDIUM,
                        "SPF authentication soft-failed",
                        "The sending server returned an SPF SOFTFAIL result, meaning it is not explicitly authorized to send for this domain.",
                        FindingModule.EMAIL_FORENSICS,
                        "SPF=SOFTFAIL"));
            }

            if (dkim == EmailSignatureResult.FAIL) {
                risk += 25;
                findings.add(new DetectedFinding(
                        FindingSeverity.HIGH,
                        "DKIM cryptographic signature failed",
                        "The message's DKIM signature did not verify, suggesting tampering in transit or a forged sender.",
                        FindingModule.EMAIL_FORENSICS,
                        "DKIM=FAIL"));
            }

            if (dmarc == EmailSignatureResult.FAIL) {
                risk += 25;
                findings.add(new DetectedFinding(
                        FindingSeverity.HIGH,
                        "DMARC policy alignment failed",
                        "DMARC check failed, indicating sender domain alignment could not be verified.",
                        FindingModule.EMAIL_FORENSICS,
                        "DMARC=FAIL"));
            }

            if (spf == SpfResult.NONE && dkim == EmailSignatureResult.NONE && dmarc == EmailSignatureResult.NONE) {
                risk += 10;
                findings.add(new DetectedFinding(
                        FindingSeverity.LOW,
                        "Email authentication headers absent",
                        "No SPF, DKIM, or DMARC authentication results were present in the message headers.",
                        FindingModule.EMAIL_FORENSICS,
                        "Authentication-Results=NONE"));
            }

            // Sender vs Reply-To / Return-Path mismatch
            String fromDomain = extractEmailDomain(fromAddress);
            String replyToDomain = extractEmailDomain(replyTo);
            String returnPathDomain = extractEmailDomain(returnPath);
            checks++;

            if (fromDomain != null && replyToDomain != null && !fromDomain.equalsIgnoreCase(replyToDomain)) {
                risk += 25;
                extraMetadata.add(new ExtractedMetadata("Reply-To Domain Mismatch", fromDomain + " != " + replyToDomain, true));
                findings.add(new DetectedFinding(
                        FindingSeverity.HIGH,
                        "Reply-To domain differs from From address",
                        "Email claims to be from " + fromAddress + " but directs replies to " + replyTo
                                + ", a common Business Email Compromise (BEC) and phishing pattern.",
                        FindingModule.EMAIL_FORENSICS,
                        "From=" + fromAddress + "; Reply-To=" + replyTo));
            }

            if (fromDomain != null && returnPathDomain != null && !fromDomain.equalsIgnoreCase(returnPathDomain)) {
                risk += 15;
                findings.add(new DetectedFinding(
                        FindingSeverity.MEDIUM,
                        "Return-Path domain differs from From header",
                        "Envelope Return-Path (" + returnPath + ") does not match the visible From domain (" + fromDomain + ").",
                        FindingModule.EMAIL_FORENSICS,
                        "From=" + fromDomain + "; Return-Path=" + returnPathDomain));
            }

            // Display name spoofing (display name contains another email address)
            if (fromDisplayName != null && fromDomain != null) {
                Matcher dm = EMAIL_IN_TEXT.matcher(fromDisplayName);
                if (dm.find() && !dm.group(1).equalsIgnoreCase(fromDomain)) {
                    risk += 30;
                    findings.add(new DetectedFinding(
                            FindingSeverity.HIGH,
                            "Sender display name impersonates another address",
                            "Display name \"" + fromDisplayName + "\" embeds a different domain than the actual sender " + fromAddress + ".",
                            FindingModule.EMAIL_FORENSICS,
                            "displayName=" + fromDisplayName + "; from=" + fromAddress));
                }
            }
            checks++;

            // Inspect body text, HTML links, and attachments
            StringBuilder textBodies = new StringBuilder();
            StringBuilder htmlBodies = new StringBuilder();
            List<String> attachments = new ArrayList<>();
            extractParts(msg, textBodies, htmlBodies, attachments);

            // Check HTML anchor mismatches first
            Matcher anchorMatcher = ANCHOR_PATTERN.matcher(htmlBodies.toString());
            while (anchorMatcher.find()) {
                String href = anchorMatcher.group(1).trim();
                String visible = anchorMatcher.group(2).replaceAll("<[^>]+>", "").trim();
                if (!href.toLowerCase(Locale.ROOT).startsWith("http")) continue;
                ExtractedEmailLink evaluated = evaluateUrl(href, visible);
                linksByUrl.putIfAbsent(evaluated.url(), evaluated);
            }

            // Extract raw URLs from plain text & HTML
            String combinedBody = textBodies + "\n" + htmlBodies;
            Matcher urlMatcher = URL_PATTERN.matcher(combinedBody);
            while (urlMatcher.find()) {
                String rawUrl = trimTrailingPunctuation(urlMatcher.group(1));
                if (!linksByUrl.containsKey(rawUrl)) {
                    linksByUrl.put(rawUrl, evaluateUrl(rawUrl, null));
                }
            }
            checks++;

            long maliciousLinks = linksByUrl.values().stream().filter(l -> l.verdict() == EmailLinkVerdict.MALICIOUS).count();
            long suspiciousLinks = linksByUrl.values().stream().filter(l -> l.verdict() == EmailLinkVerdict.SUSPICIOUS).count();
            extraMetadata.add(new ExtractedMetadata("Extracted URLs", String.valueOf(linksByUrl.size()), maliciousLinks > 0 || suspiciousLinks > 0));

            for (ExtractedEmailLink link : linksByUrl.values()) {
                if (link.verdict() == EmailLinkVerdict.MALICIOUS) {
                    risk += 30;
                    findings.add(new DetectedFinding(
                            FindingSeverity.HIGH,
                            "High-risk phishing or malicious URL detected",
                            "Link to " + link.resolvedDomain() + " flagged: " + link.reason(),
                            FindingModule.EMAIL_FORENSICS,
                            truncate(link.url(), 512)));
                } else if (link.verdict() == EmailLinkVerdict.SUSPICIOUS) {
                    risk += 15;
                    findings.add(new DetectedFinding(
                            FindingSeverity.MEDIUM,
                            "Suspicious embedded URL detected",
                            "Link to " + link.resolvedDomain() + " flagged: " + link.reason(),
                            FindingModule.EMAIL_FORENSICS,
                            truncate(link.url(), 512)));
                }
            }

            // Suspicious attachments check
            if (!attachments.isEmpty()) {
                extraMetadata.add(new ExtractedMetadata("Email Attachments", String.join(", ", attachments), false));
                for (String att : attachments) {
                    String lower = att.toLowerCase(Locale.ROOT);
                    String ext = lower.contains(".") ? lower.substring(lower.lastIndexOf('.') + 1) : "";
                    boolean doubleExt = lower.matches(".*\\.(pdf|doc|docx|xls|jpg|png)\\.(exe|scr|js|vbs|bat|ps1|zip)$");
                    if (doubleExt || DANGEROUS_EXTS.contains(ext)) {
                        risk += 30;
                        findings.add(new DetectedFinding(
                                FindingSeverity.HIGH,
                                "Dangerous email attachment detected",
                                "Email carries attachment \"" + att + "\" with high-risk executable/script extension.",
                                FindingModule.EMAIL_FORENSICS,
                                "attachment=" + att));
                    }
                }
            }
            checks++;

            // Urgent social-engineering language in subject
            if (subject != null) {
                String subjLower = subject.toLowerCase(Locale.ROOT);
                if (subjLower.contains("urgent") || subjLower.contains("suspended") || subjLower.contains("wire transfer")
                        || subjLower.contains("action required") || subjLower.contains("verify your account")
                        || subjLower.contains("password expire")) {
                    risk += 12;
                    findings.add(new DetectedFinding(
                            FindingSeverity.LOW,
                            "Urgency or credential lure keywords in subject",
                            "Subject line \"" + subject + "\" uses common social-engineering urgency cues.",
                            FindingModule.EMAIL_FORENSICS,
                            "Subject=" + subject));
                }
            }
            checks++;

        } catch (Exception e) {
            // Fallback raw parse so corrupted/synthetic EML still yields useful metadata
            risk += 20;
            findings.add(new DetectedFinding(
                    FindingSeverity.MEDIUM,
                    "EML message contained MIME parsing anomalies",
                    "Standard MIME parser reported: " + e.getMessage(),
                    FindingModule.EMAIL_FORENSICS,
                    "mimeParserError"));
            rawHeaderFallback(filePath, extraMetadata, linksByUrl);
        }

        return new EmailAnalysisResult(
                fromDisplayName,
                fromAddress,
                replyTo,
                subject,
                receivedHops,
                spf,
                dkim,
                dmarc,
                sentAt,
                new ArrayList<>(linksByUrl.values()),
                extraMetadata,
                findings,
                Math.max(0, Math.min(100, risk)),
                Math.max(1, checks));
    }

    private void rawHeaderFallback(Path filePath, List<ExtractedMetadata> metadata, Map<String, ExtractedEmailLink> links) {
        try {
            String raw = Files.readString(filePath, StandardCharsets.ISO_8859_1);
            Matcher m = URL_PATTERN.matcher(raw);
            while (m.find() && links.size() < 25) {
                String url = trimTrailingPunctuation(m.group(1));
                links.putIfAbsent(url, evaluateUrl(url, null));
            }
            metadata.add(new ExtractedMetadata("Fallback Raw EML Scan", "Completed", true));
        } catch (IOException ignored) {
        }
    }

    private void extractParts(Part part, StringBuilder textOut, StringBuilder htmlOut, List<String> attachments)
            throws MessagingException, IOException {
        String disp = part.getDisposition();
        String fileName = part.getFileName();
        if (fileName != null && !fileName.isBlank()) {
            attachments.add(fileName.trim());
        }
        if (Part.ATTACHMENT.equalsIgnoreCase(disp)) {
            return;
        }
        if (part.isMimeType("text/plain")) {
            Object content = part.getContent();
            if (content != null) textOut.append(content).append('\n');
        } else if (part.isMimeType("text/html")) {
            Object content = part.getContent();
            if (content != null) htmlOut.append(content).append('\n');
        } else if (part.isMimeType("multipart/*")) {
            Object content = part.getContent();
            if (content instanceof Multipart mp) {
                for (int i = 0; i < mp.getCount(); i++) {
                    BodyPart bp = mp.getBodyPart(i);
                    extractParts(bp, textOut, htmlOut, attachments);
                }
            }
        }
    }

    private ExtractedEmailLink evaluateUrl(String url, String anchorVisibleText) {
        String safeUrl = truncate(url, 4096);
        String host = "unknown";
        String pathAndQuery = "";
        String scheme = "http";
        try {
            URI uri = URI.create(safeUrl);
            if (uri.getHost() != null) host = uri.getHost().toLowerCase(Locale.ROOT);
            if (uri.getScheme() != null) scheme = uri.getScheme().toLowerCase(Locale.ROOT);
            pathAndQuery = ((uri.getPath() == null ? "" : uri.getPath()) + " " + (uri.getQuery() == null ? "" : uri.getQuery()))
                    .toLowerCase(Locale.ROOT);
        } catch (Exception ignored) {
            return new ExtractedEmailLink(safeUrl, host, EmailLinkVerdict.SUSPICIOUS, "Malformed URL syntax");
        }

        List<String> reasons = new ArrayList<>();
        int score = 0;

        if (safeUrl.contains("@")) {
            score += 45;
            reasons.add("contains '@' credential/authority obfuscation");
        }
        if (IP_HOST_PATTERN.matcher(host).matches()) {
            score += 45;
            reasons.add("uses a raw IP address instead of a domain");
        }
        if (host.contains("xn--")) {
            score += 40;
            reasons.add("uses Punycode/IDN homograph encoding");
        }
        String tld = host.contains(".") ? host.substring(host.lastIndexOf('.') + 1) : "";
        if (SUSPICIOUS_TLDS.contains(tld)) {
            score += 25;
            reasons.add("uses high-abuse TLD (." + tld + ")");
        }
        if (SHORTENERS.contains(host)) {
            score += 20;
            reasons.add("uses a URL shortener obscuring the final destination");
        }
        long dots = host.chars().filter(ch -> ch == '.').count();
        if (dots >= 4) {
            score += 20;
            reasons.add("excessive subdomain depth (" + dots + " labels)");
        }
        final String finalHost = host;
        final String finalPathAndQuery = pathAndQuery;
        boolean hasPhishKeyword = PHISH_PATH_KEYWORDS.stream()
                .anyMatch(k -> finalPathAndQuery.contains(k) || finalHost.contains(k));
        if (hasPhishKeyword) {
            score += 20;
            reasons.add("contains credential/verification keywords");
            if ("http".equals(scheme)) {
                score += 20;
                reasons.add("unencrypted HTTP on a sensitive path");
            }
        }
        if (anchorVisibleText != null && anchorVisibleText.toLowerCase(Locale.ROOT).startsWith("http")) {
            try {
                String visibleHost = URI.create(anchorVisibleText.trim()).getHost();
                if (visibleHost != null && !visibleHost.equalsIgnoreCase(host)) {
                    score += 50;
                    reasons.add("anchor text displays " + visibleHost + " but links to " + host);
                }
            } catch (Exception ignored) {
            }
        }

        EmailLinkVerdict verdict;
        if (score >= 45) {
            verdict = EmailLinkVerdict.MALICIOUS;
        } else if (score >= 20) {
            verdict = EmailLinkVerdict.SUSPICIOUS;
        } else {
            verdict = EmailLinkVerdict.SAFE;
        }

        String reason = reasons.isEmpty() ? "No high-risk URL indicators observed" : String.join("; ", reasons);
        return new ExtractedEmailLink(safeUrl, truncate(host, 255), verdict, reason);
    }

    private SpfResult parseSpf(String authText) {
        if (authText.contains("spf=fail") || authText.contains("received-spf: fail")) return SpfResult.FAIL;
        if (authText.contains("spf=softfail") || authText.contains("received-spf: softfail")) return SpfResult.SOFTFAIL;
        if (authText.contains("spf=pass") || authText.contains("received-spf: pass")) return SpfResult.PASS;
        return SpfResult.NONE;
    }

    private EmailSignatureResult parseSignature(String authText, String key) {
        if (authText.contains(key + "=fail") || authText.contains(key + "=permerror")) return EmailSignatureResult.FAIL;
        if (authText.contains(key + "=pass")) return EmailSignatureResult.PASS;
        return EmailSignatureResult.NONE;
    }

    private String extractEmailDomain(String email) {
        if (email == null) return null;
        int at = email.lastIndexOf('@');
        if (at < 0 || at == email.length() - 1) return null;
        return email.substring(at + 1).replace(">", "").trim().toLowerCase(Locale.ROOT);
    }

    private String stripAngleBrackets(String s) {
        if (s == null) return null;
        return s.trim().replaceAll("^<|>$", "").trim();
    }

    private String trimTrailingPunctuation(String url) {
        return url.replaceAll("[.,;)>\"']+$", "");
    }

    private String truncate(String s, int max) {
        if (s == null) return null;
        return s.length() <= max ? s : s.substring(0, max);
    }
}
