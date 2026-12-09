package com.tracevault.backend.service.forensic;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import org.springframework.stereotype.Component;

import com.tracevault.backend.dto.AnalysisDetailDTO;

/**
 * Pure-Java multi-page PDF 1.4 generator for TraceVault forensic investigation reports.
 * Produces valid, standards-compliant PDF files with no external native or third-party dependencies.
 */
@Component
public class PdfReportGenerator {

    private static final float PAGE_WIDTH = 595.28f;  // A4 width in pt
    private static final float PAGE_HEIGHT = 841.89f; // A4 height in pt
    private static final float MARGIN_X = 46f;
    private static final float CONTENT_WIDTH = PAGE_WIDTH - (MARGIN_X * 2);
    private static final float TOP_Y = PAGE_HEIGHT - 48f;
    private static final float BOTTOM_Y = 54f;

    private static final ZoneId JST_ZONE = ZoneId.of("Asia/Tokyo");
    private static final DateTimeFormatter DATE_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm 'JST'");

    public byte[] generatePdfBytes(AnalysisDetailDTO detail) {
        PdfWriter doc = new PdfWriter();

        // Top header banner
        doc.drawBanner(
                "TraceVault — Digital Forensic Investigation Report",
                "Report " + safe(detail.report() != null ? detail.report().reportCode() : "PENDING")
                        + "  |  Case " + safe(detail.caseNumber())
                        + "  |  Analyst: " + safe(detail.analystName()));

        // Executive Verdict Box
        String riskText = (detail.riskScore() != null ? detail.riskScore() + "/100" : "N/A")
                + " (" + formatLabel(detail.riskLabel()) + ")";
        String integrityText = "VERIFIED_INTACT".equals(detail.integrityStatus())
                ? "VERIFIED INTACT" : formatLabel(detail.integrityStatus());
        String confidenceText = detail.aiSummary() != null
                ? detail.aiSummary().confidencePct() + "% (" + detail.checksCount() + " checks)"
                : detail.checksCount() + " checks";

        doc.drawSummaryStrip(
                "Risk Score: " + riskText,
                "Integrity: " + integrityText,
                "Findings: " + detail.findings().size(),
                "AI Confidence: " + confidenceText);

        // 1. Evidence Details
        doc.section("1. Evidence Details & Integrity Verification");
        doc.keyValue("File Name", safe(detail.fileName()));
        doc.keyValue("Format / Version", safe(detail.formatVersion() != null ? detail.formatVersion() : detail.format()));
        doc.keyValue("File Size", formatBytes(detail.fileSizeBytes()) + " (" + detail.fileSizeBytes() + " bytes)");
        doc.keyValue("Analysis Type", formatLabel(detail.analysisType()));
        doc.keyValue("Uploaded At", formatTime(detail.uploadedAt()));
        doc.keyValue("Analyzed At", formatTime(detail.completedAt() != null ? detail.completedAt() : detail.startedAt()));
        doc.keyValue("Integrity Status", integrityText);
        doc.keyValueMono("SHA-256 Hash", safe(detail.sha256Hash()));

        // 2. AI Analysis Summary
        doc.section("2. AI-Assisted Analysis Summary");
        if (detail.aiSummary() != null) {
            doc.note("Engine: " + safe(detail.aiSummary().flowId())
                    + "  |  Confidence: " + detail.aiSummary().confidencePct()
                    + "%  |  AI-generated interpretation — verify against recorded findings.");
            doc.paragraph(detail.aiSummary().summaryText());
            if (detail.aiSummary().keyRisks() != null && !detail.aiSummary().keyRisks().isEmpty()) {
                doc.keyValue("Key Risk Signals", String.join("  •  ", detail.aiSummary().keyRisks()));
            }
        } else {
            doc.paragraph("No AI summary recorded for this analysis.");
        }

        // 3. Module Risk Breakdown
        if (!detail.moduleScores().isEmpty()) {
            doc.section("3. Forensic Module Risk Scores");
            for (AnalysisDetailDTO.ModuleScoreItem ms : detail.moduleScores()) {
                doc.scoreBar(formatLabel(ms.module()), ms.score());
            }
        }

        // 4. Detailed Findings
        doc.section("4. Recorded Forensic Findings (" + detail.findings().size() + ")");
        if (detail.findings().isEmpty()) {
            doc.paragraph("No suspicious indicators or anomalies were detected during automated inspection.");
        } else {
            int idx = 1;
            for (AnalysisDetailDTO.FindingItem f : detail.findings()) {
                doc.findingItem(idx++, f.severity(), formatLabel(f.module()), f.title(), f.description(), f.evidenceRef());
            }
        }

        // 5. Email Forensics (only for EML)
        if (detail.email() != null) {
            AnalysisDetailDTO.EmailDetail em = detail.email();
            doc.section("5. Email Forensics & Link Inspection");
            doc.keyValue("From", (em.fromDisplayName() != null ? em.fromDisplayName() + " " : "") + "<" + safe(em.fromAddress()) + ">");
            if (em.replyTo() != null) doc.keyValue("Reply-To", em.replyTo());
            doc.keyValue("Subject", safe(em.subject()));
            if (em.sentAt() != null) doc.keyValue("Sent Timestamp", formatTime(em.sentAt()));
            doc.keyValue("Authentication", "SPF: " + safe(em.spfResult())
                    + "   |   DKIM: " + safe(em.dkimResult())
                    + "   |   DMARC: " + safe(em.dmarcResult()));
            if (!em.links().isEmpty()) {
                doc.subHeading("Extracted URLs (" + em.links().size() + ")");
                for (AnalysisDetailDTO.EmailLinkItem link : em.links()) {
                    doc.bullet("[" + safe(link.verdict()) + "] " + safe(link.resolvedDomain()) + " — " + safe(link.url()));
                }
            }
            if (!em.receivedHops().isEmpty()) {
                doc.subHeading("Mail Routing Hops (" + em.receivedHops().size() + ")");
                int hop = 1;
                for (String h : em.receivedHops()) {
                    doc.bullet("Hop " + (hop++) + ": " + h);
                }
            }
        }

        // 6. Extracted Metadata
        if (!detail.metadataFields().isEmpty()) {
            doc.section("6. Extracted File Metadata (" + detail.metadataFields().size() + " fields)");
            for (AnalysisDetailDTO.MetadataItem m : detail.metadataFields()) {
                String label = m.anomaly() ? m.key() + " [ANOMALY]" : m.key();
                doc.keyValue(label, safe(m.value()));
            }
        }

        // 7. Investigation Timeline
        if (!detail.timeline().isEmpty()) {
            doc.section("7. Investigation Timeline");
            for (AnalysisDetailDTO.TimelineItem t : detail.timeline()) {
                String grp = t.aiGroup() != null && !t.aiGroup().isBlank() ? " [" + t.aiGroup() + "]" : "";
                doc.bullet(formatTime(t.occurredAt()) + " — " + safe(t.title()) + grp
                        + (t.detail() != null && !t.detail().isBlank() ? ": " + t.detail() : ""));
            }
        }

        // 8. Chain of Custody
        if (!detail.custody().isEmpty()) {
            doc.section("8. Chain of Custody Audit Log");
            for (AnalysisDetailDTO.CustodyItem c : detail.custody()) {
                String hashShort = c.hashAtEvent() != null && c.hashAtEvent().length() > 16
                        ? " | SHA-256: " + c.hashAtEvent().substring(0, 16) + "..."
                        : "";
                doc.bullet(formatTime(c.occurredAt()) + " — " + safe(c.actorName())
                        + " (" + safe(c.actorType()) + "): " + safe(c.action()) + hashShort);
            }
        }

        // 9. Limitations & Disclaimer
        doc.section("9. Limitations & Forensic Disclaimer");
        List<String> limits = detail.report() != null && detail.report().limitations() != null
                && !detail.report().limitations().isEmpty()
                ? detail.report().limitations()
                : List.of("Findings are automated indicators and require qualified human examiner review.");
        for (String lim : limits) {
            doc.bullet(lim);
        }

        return doc.build();
    }

    public Path writePdfToDisk(Path reportsDir, String reportCode, AnalysisDetailDTO detail) throws IOException {
        Files.createDirectories(reportsDir);
        String safeCode = reportCode.replaceAll("[^A-Za-z0-9_-]", "_");
        Path out = reportsDir.resolve(safeCode + ".pdf").toAbsolutePath().normalize();
        if (!out.startsWith(reportsDir.toAbsolutePath().normalize())) {
            throw new IllegalStateException("Invalid report output path.");
        }
        Files.write(out, generatePdfBytes(detail));
        return out;
    }

    private static String safe(String s) {
        return s == null || s.isBlank() ? "N/A" : s;
    }

    private static String formatLabel(String enumStr) {
        if (enumStr == null || enumStr.isBlank()) return "N/A";
        String[] parts = enumStr.toLowerCase(Locale.ROOT).split("_");
        StringBuilder sb = new StringBuilder();
        for (String p : parts) {
            if (p.isEmpty()) continue;
            if (!sb.isEmpty()) sb.append(' ');
            sb.append(Character.toUpperCase(p.charAt(0))).append(p.substring(1));
        }
        return sb.toString();
    }

    private static String formatTime(OffsetDateTime dt) {
        return dt == null ? "N/A" : DATE_FMT.format(dt.atZoneSameInstant(JST_ZONE));
    }

    private static String formatBytes(long bytes) {
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1024 * 1024) return String.format(Locale.ROOT, "%.1f KB", bytes / 1024.0);
        return String.format(Locale.ROOT, "%.2f MB", bytes / (1024.0 * 1024.0));
    }

    /**
     * Minimal, rock-solid multi-page PDF 1.4 layout builder using built-in Type1 fonts
     * (Helvetica, Helvetica-Bold, Courier).
     */
    private static final class PdfWriter {
        private final List<StringBuilder> pages = new ArrayList<>();
        private StringBuilder cur;
        private float y;

        PdfWriter() {
            newPage();
        }

        private void newPage() {
            cur = new StringBuilder();
            pages.add(cur);
            y = TOP_Y;
        }

        private void ensureSpace(float needed) {
            if (y - needed < BOTTOM_Y) {
                newPage();
            }
        }

        void drawBanner(String title, String subtitle) {
            float bannerH = 56f;
            float bannerY = y - bannerH;
            // Deep slate header rectangle
            cur.append("0.06 0.09 0.16 rg ")
                    .append(fmt(MARGIN_X)).append(' ').append(fmt(bannerY)).append(' ')
                    .append(fmt(CONTENT_WIDTH)).append(' ').append(fmt(bannerH)).append(" re f\n");
            // Emerald accent strip on left
            cur.append("0.06 0.72 0.51 rg ")
                    .append(fmt(MARGIN_X)).append(' ').append(fmt(bannerY)).append(" 5 ")
                    .append(fmt(bannerH)).append(" re f\n");
            // Title text in white
            drawText("F2", 14.5f, MARGIN_X + 16f, bannerY + 33f, "1 1 1 rg", title);
            drawText("F1", 8.8f, MARGIN_X + 16f, bannerY + 14f, "0.78 0.85 0.90 rg", subtitle);
            y = bannerY - 14f;
        }

        void drawSummaryStrip(String c1, String c2, String c3, String c4) {
            ensureSpace(34f);
            float h = 24f;
            float boxY = y - h;
            cur.append("0.94 0.97 0.96 rg ")
                    .append(fmt(MARGIN_X)).append(' ').append(fmt(boxY)).append(' ')
                    .append(fmt(CONTENT_WIDTH)).append(' ').append(fmt(h)).append(" re f\n");
            cur.append("0.82 0.88 0.86 RG 0.6 w ")
                    .append(fmt(MARGIN_X)).append(' ').append(fmt(boxY)).append(' ')
                    .append(fmt(CONTENT_WIDTH)).append(' ').append(fmt(h)).append(" re S\n");
            String line = c1 + "   |   " + c2 + "   |   " + c3 + "   |   " + c4;
            drawText("F2", 8.5f, MARGIN_X + 10f, boxY + 8.5f, "0.06 0.09 0.16 rg", line);
            y = boxY - 12f;
        }

        void section(String title) {
            ensureSpace(32f);
            y -= 6f;
            drawText("F2", 11.5f, MARGIN_X, y, "0.06 0.09 0.16 rg", title);
            y -= 5f;
            cur.append("0.06 0.72 0.51 RG 1.1 w ")
                    .append(fmt(MARGIN_X)).append(' ').append(fmt(y)).append(" m ")
                    .append(fmt(MARGIN_X + CONTENT_WIDTH)).append(' ').append(fmt(y)).append(" l S\n");
            y -= 13f;
        }

        void subHeading(String title) {
            ensureSpace(20f);
            y -= 3f;
            drawText("F2", 9.5f, MARGIN_X, y, "0.18 0.24 0.32 rg", title);
            y -= 13f;
        }

        void note(String text) {
            for (String line : wrap(text, 92)) {
                ensureSpace(13f);
                drawText("F1", 8.3f, MARGIN_X, y, "0.38 0.45 0.54 rg", line);
                y -= 11.5f;
            }
            y -= 3f;
        }

        void paragraph(String text) {
            if (text == null || text.isBlank()) return;
            for (String line : wrap(text, 88)) {
                ensureSpace(14f);
                drawText("F1", 9.5f, MARGIN_X, y, "0.12 0.16 0.22 rg", line);
                y -= 13.2f;
            }
            y -= 4f;
        }

        void keyValue(String key, String value) {
            List<String> wrapped = wrap(value == null ? "N/A" : value, 64);
            ensureSpace(13.5f * Math.max(1, wrapped.size()));
            drawText("F2", 8.8f, MARGIN_X, y, "0.24 0.30 0.38 rg", key + ":");
            for (int i = 0; i < wrapped.size(); i++) {
                drawText("F1", 8.8f, MARGIN_X + 148f, y, "0.10 0.14 0.20 rg", wrapped.get(i));
                y -= 12.8f;
            }
        }

        void keyValueMono(String key, String value) {
            ensureSpace(15f);
            drawText("F2", 8.8f, MARGIN_X, y, "0.24 0.30 0.38 rg", key + ":");
            drawText("F3", 7.6f, MARGIN_X + 148f, y, "0.06 0.38 0.28 rg", value);
            y -= 14f;
        }

        void scoreBar(String label, int score) {
            ensureSpace(16f);
            drawText("F1", 8.8f, MARGIN_X, y, "0.15 0.20 0.28 rg", label);
            float barX = MARGIN_X + 148f;
            float barW = 240f;
            float barH = 7f;
            cur.append("0.91 0.93 0.95 rg ")
                    .append(fmt(barX)).append(' ').append(fmt(y + 1f)).append(' ')
                    .append(fmt(barW)).append(' ').append(fmt(barH)).append(" re f\n");
            String barColor = score >= 65 ? "0.86 0.15 0.15 rg "
                    : (score >= 30 ? "0.80 0.54 0.02 rg " : "0.06 0.72 0.51 rg ");
            float fillW = Math.max(2f, (barW * Math.max(0, Math.min(100, score))) / 100f);
            cur.append(barColor)
                    .append(fmt(barX)).append(' ').append(fmt(y + 1f)).append(' ')
                    .append(fmt(fillW)).append(' ').append(fmt(barH)).append(" re f\n");
            drawText("F2", 8.8f, barX + barW + 10f, y, "0.10 0.14 0.20 rg", score + " / 100");
            y -= 15f;
        }

        void findingItem(int num, String severity, String module, String title, String description, String ref) {
            List<String> descLines = wrap(description, 84);
            ensureSpace(26f + descLines.size() * 12.5f);
            String sevColor = "HIGH".equals(severity) ? "0.78 0.12 0.12 rg"
                    : ("MEDIUM".equals(severity) ? "0.72 0.45 0.02 rg" : "0.04 0.48 0.33 rg");
            drawText("F2", 9.2f, MARGIN_X, y, sevColor, num + ". [" + severity + "]");
            drawText("F2", 9.2f, MARGIN_X + 68f, y, "0.08 0.12 0.18 rg", title + "  (" + module + ")");
            y -= 12.8f;
            for (String line : descLines) {
                drawText("F1", 8.6f, MARGIN_X + 14f, y, "0.22 0.27 0.34 rg", line);
                y -= 11.8f;
            }
            if (ref != null && !ref.isBlank()) {
                for (String line : wrap("Evidence Ref: " + ref, 88)) {
                    drawText("F3", 7.5f, MARGIN_X + 14f, y, "0.40 0.46 0.55 rg", line);
                    y -= 10.5f;
                }
            }
            y -= 4f;
        }

        void bullet(String text) {
            List<String> lines = wrap(text, 84);
            ensureSpace(12.5f * Math.max(1, lines.size()));
            for (int i = 0; i < lines.size(); i++) {
                String prefix = i == 0 ? "- " : "  ";
                drawText("F1", 8.6f, MARGIN_X + 4f, y, "0.15 0.20 0.27 rg", prefix + lines.get(i));
                y -= 12f;
            }
            y -= 1.5f;
        }

        private void drawText(String font, float size, float x, float yPos, String colorCmd, String text) {
            cur.append(colorCmd).append(" BT /").append(font).append(' ')
                    .append(fmt(size)).append(" Tf ")
                    .append(fmt(x)).append(' ').append(fmt(yPos)).append(" Td (")
                    .append(escapePdf(text)).append(") Tj ET\n");
        }

        byte[] build() {
            int totalPages = pages.size();
            for (int i = 0; i < totalPages; i++) {
                StringBuilder p = pages.get(i);
                p.append("0.85 0.88 0.91 RG 0.5 w ")
                        .append(fmt(MARGIN_X)).append(" 38 m ")
                        .append(fmt(MARGIN_X + CONTENT_WIDTH)).append(" 38 l S\n");
                String footer = "TraceVault Forensic Intelligence Suite  |  Confidential Investigation Record  |  Page "
                        + (i + 1) + " of " + totalPages;
                p.append("0.45 0.51 0.60 rg BT /F1 7.8 Tf ")
                        .append(fmt(MARGIN_X)).append(" 25 Td (")
                        .append(escapePdf(footer)).append(") Tj ET\n");
            }

            // Assemble PDF objects:
            // 1: Catalog, 2: Pages, 3: Helvetica, 4: Helvetica-Bold, 5: Courier
            // For each page i: (6 + 2*i) = Page object, (7 + 2*i) = Content stream
            List<byte[]> objects = new ArrayList<>();
            int pageCount = pages.size();
            StringBuilder kids = new StringBuilder();
            for (int i = 0; i < pageCount; i++) {
                kids.append(6 + 2 * i).append(" 0 R ");
            }

            objects.add("<< /Type /Catalog /Pages 2 0 R >>".getBytes(StandardCharsets.ISO_8859_1));
            objects.add(("<< /Type /Pages /Kids [ " + kids + "] /Count " + pageCount + " >>").getBytes(StandardCharsets.ISO_8859_1));
            objects.add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".getBytes(StandardCharsets.ISO_8859_1));
            objects.add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>".getBytes(StandardCharsets.ISO_8859_1));
            objects.add("<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>".getBytes(StandardCharsets.ISO_8859_1));

            for (int i = 0; i < pageCount; i++) {
                int contentObjId = 7 + 2 * i;
                String pageDict = String.format(Locale.ROOT,
                        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] "
                                + "/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> "
                                + "/Contents %d 0 R >>",
                        PAGE_WIDTH, PAGE_HEIGHT, contentObjId);
                objects.add(pageDict.getBytes(StandardCharsets.ISO_8859_1));

                byte[] streamBytes = pages.get(i).toString().getBytes(StandardCharsets.ISO_8859_1);
                ByteArrayOutputStream streamObj = new ByteArrayOutputStream();
                writeAscii(streamObj, "<< /Length " + streamBytes.length + " >>\nstream\n");
                streamObj.writeBytes(streamBytes);
                writeAscii(streamObj, "endstream");
                objects.add(streamObj.toByteArray());
            }

            ByteArrayOutputStream out = new ByteArrayOutputStream();
            writeAscii(out, "%PDF-1.4\n%\u00E2\u00E3\u00CF\u00D3\n");
            List<Integer> offsets = new ArrayList<>();
            for (int i = 0; i < objects.size(); i++) {
                offsets.add(out.size());
                writeAscii(out, (i + 1) + " 0 obj\n");
                out.writeBytes(objects.get(i));
                writeAscii(out, "\nendobj\n");
            }

            int xrefOffset = out.size();
            writeAscii(out, "xref\n0 " + (objects.size() + 1) + "\n");
            writeAscii(out, "0000000000 65535 f \n");
            for (int offset : offsets) {
                writeAscii(out, String.format(Locale.ROOT, "%010d 00000 n \n", offset));
            }
            writeAscii(out, "trailer\n<< /Size " + (objects.size() + 1) + " /Root 1 0 R >>\n");
            writeAscii(out, "startxref\n" + xrefOffset + "\n%%EOF\n");
            return out.toByteArray();
        }

        private static void writeAscii(ByteArrayOutputStream out, String s) {
            out.writeBytes(s.getBytes(StandardCharsets.ISO_8859_1));
        }

        private static String fmt(float v) {
            return String.format(Locale.ROOT, "%.2f", v);
        }

        private static String escapePdf(String raw) {
            if (raw == null) return "";
            StringBuilder sb = new StringBuilder(raw.length() + 8);
            for (int i = 0; i < raw.length(); i++) {
                char ch = raw.charAt(i);
                if (ch == '\r' || ch == '\n' || ch == '\t') {
                    sb.append(' ');
                } else if (ch == '\\' || ch == '(' || ch == ')') {
                    sb.append('\\').append(ch);
                } else if (ch >= 32 && ch <= 126) {
                    sb.append(ch);
                } else if (ch == '\u2014' || ch == '\u2013') {
                    sb.append('-');
                } else if (ch == '\u2022' || ch == '\u00B7') {
                    sb.append('*');
                } else if (ch == '\u2018' || ch == '\u2019') {
                    sb.append('\'');
                } else if (ch == '\u201C' || ch == '\u201D') {
                    sb.append('"');
                } else if (ch == '\u2026') {
                    sb.append("...");
                } else {
                    sb.append(' ');
                }
            }
            return sb.toString();
        }

        private static List<String> wrap(String text, int maxChars) {
            List<String> lines = new ArrayList<>();
            if (text == null || text.isBlank()) {
                lines.add("");
                return lines;
            }
            String clean = text.replaceAll("\\s+", " ").trim();
            while (clean.length() > maxChars) {
                int split = clean.lastIndexOf(' ', maxChars);
                if (split <= maxChars / 3) {
                    split = maxChars;
                }
                lines.add(clean.substring(0, split).trim());
                clean = clean.substring(split).trim();
            }
            if (!clean.isEmpty()) {
                lines.add(clean);
            }
            return lines;
        }
    }
}
