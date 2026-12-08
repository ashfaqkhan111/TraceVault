package com.tracevault.backend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.OffsetDateTime;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.tracevault.backend.dto.AnalysisDetailDTO;
import com.tracevault.backend.enms.AnalysisModule;
import com.tracevault.backend.enms.EmailLinkVerdict;
import com.tracevault.backend.enms.EmailSignatureResult;
import com.tracevault.backend.enms.EvidenceFormat;
import com.tracevault.backend.enms.FindingSeverity;
import com.tracevault.backend.enms.RiskLabel;
import com.tracevault.backend.enms.SpfResult;
import com.tracevault.backend.service.forensic.EmailForensicsAnalyzer;
import com.tracevault.backend.service.forensic.FileMetadataAnalyzer;
import com.tracevault.backend.service.forensic.ForensicModels.EmailAnalysisResult;
import com.tracevault.backend.service.forensic.ForensicModels.FileMetadataResult;
import com.tracevault.backend.service.forensic.ForensicModels.MalwareTriageResult;
import com.tracevault.backend.service.forensic.GeminiAiService;
import com.tracevault.backend.service.forensic.MalwareTriageAnalyzer;
import com.tracevault.backend.service.forensic.PdfReportGenerator;

import tools.jackson.databind.ObjectMapper;

class ForensicPipelineTests {

    private final FileMetadataAnalyzer fileAnalyzer = new FileMetadataAnalyzer();
    private final EmailForensicsAnalyzer emailAnalyzer = new EmailForensicsAnalyzer();
    private final MalwareTriageAnalyzer malwareAnalyzer = new MalwareTriageAnalyzer();
    private final PdfReportGenerator pdfGenerator = new PdfReportGenerator();

    @Test
    void pdfMetadataAndMalwareTriageDetectsTamperingAndJavascript(@TempDir Path tempDir) throws Exception {
        String fakePdf = """
                %PDF-1.7
                1 0 obj
                << /Title (Wire Receipt) /Author (Finance Dept) /Creator (Microsoft Word) /Producer (PDF Editor Pro)
                   /CreationDate (D:20261001090000Z) /ModDate (D:20261015120000Z) >>
                endobj
                2 0 obj
                << /OpenAction << /S /JavaScript /JS (app.alert('payload')) >> >>
                endobj
                %%EOF
                % incremental revision
                %%EOF
                """;
        Path pdfFile = tempDir.resolve("wire_receipt.pdf");
        Files.writeString(pdfFile, fakePdf, StandardCharsets.ISO_8859_1);
        String sha = sha256(pdfFile);

        FileMetadataResult meta = fileAnalyzer.analyze(pdfFile, EvidenceFormat.PDF, sha);
        assertTrue(meta.hashVerified());
        assertEquals("PDF 1.7", meta.formatVersion());
        assertTrue(meta.findings().stream().anyMatch(f -> f.title().contains("Authoring tool differs")));
        assertTrue(meta.findings().stream().anyMatch(f -> f.title().contains("Post-creation modification")));
        assertTrue(meta.findings().stream().anyMatch(f -> f.title().contains("incremental PDF saves")));

        MalwareTriageResult triage = malwareAnalyzer.analyze(pdfFile, "wire_receipt.pdf", EvidenceFormat.PDF);
        assertTrue(triage.malwareTriageScore() >= 50);
        assertTrue(triage.findings().stream().anyMatch(f -> f.title().contains("Embedded JavaScript")));
        assertTrue(triage.findings().stream().anyMatch(f -> f.title().contains("automatic open action")));
    }

    @Test
    void emailForensicsDetectsSpoofingAuthFailuresAndPhishingLinks(@TempDir Path tempDir) throws Exception {
        String eml = """
                Received: from mail-evil.example (198.51.100.77) by mx.corp.test; Mon, 24 Oct 2026 09:30:00 +0000
                Authentication-Results: mx.corp.test; spf=fail; dkim=fail; dmarc=fail
                From: "CEO Office" <ceo@trusted-bank.com>
                Reply-To: attacker@evil-payments.xyz
                Return-Path: <bounce@spoofed-host.ru>
                Subject: URGENT: Wire transfer action required
                Date: Mon, 24 Oct 2026 09:29:00 +0000
                MIME-Version: 1.0
                Content-Type: text/html; charset=UTF-8

                <html><body>
                <p>Please verify your account immediately:</p>
                <a href="http://198.51.100.77/login/verify">https://trusted-bank.com/portal</a>
                </body></html>
                """;
        Path emlFile = tempDir.resolve("phish.eml");
        Files.writeString(emlFile, eml, StandardCharsets.UTF_8);

        EmailAnalysisResult res = emailAnalyzer.analyze(emlFile);
        assertEquals(SpfResult.FAIL, res.spfResult());
        assertEquals(EmailSignatureResult.FAIL, res.dkimResult());
        assertEquals(EmailSignatureResult.FAIL, res.dmarcResult());
        assertEquals("ceo@trusted-bank.com", res.fromAddress());
        assertEquals("attacker@evil-payments.xyz", res.replyTo());
        assertEquals(1, res.receivedHops().size());
        assertFalse(res.links().isEmpty());
        assertEquals(EmailLinkVerdict.MALICIOUS, res.links().get(0).verdict());
        assertTrue(res.emailForensicsScore() >= 75);
        assertTrue(res.findings().stream().anyMatch(f -> f.severity() == FindingSeverity.HIGH));
    }

    @Test
    void malwareTriageDetectsEicarAndArchiveHazards(@TempDir Path tempDir) throws Exception {
        Path eicar = tempDir.resolve("invoice.pdf.exe");
        Files.writeString(eicar,
                "MZ\0\0X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
                StandardCharsets.ISO_8859_1);
        MalwareTriageResult eicarRes = malwareAnalyzer.analyze(eicar, "invoice.pdf.exe", EvidenceFormat.EXE);
        assertTrue(eicarRes.malwareTriageScore() >= 90);
        assertTrue(eicarRes.findings().stream().anyMatch(f -> f.title().contains("EICAR")));
        assertTrue(eicarRes.findings().stream().anyMatch(f -> f.title().contains("double file extension")));

        // ZIP with VBA macro + nested executable + path traversal
        Path zipFile = tempDir.resolve("bundle.zip");
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(baos)) {
            zos.putNextEntry(new ZipEntry("word/vbaProject.bin"));
            zos.write("macro".getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
            zos.putNextEntry(new ZipEntry("../evil/dropper.ps1"));
            zos.write("powershell -enc AAAA".getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        Files.write(zipFile, baos.toByteArray());
        MalwareTriageResult zipRes = malwareAnalyzer.analyze(zipFile, "bundle.zip", EvidenceFormat.ZIP);
        assertTrue(zipRes.findings().stream().anyMatch(f -> f.title().contains("VBA macro")));
        assertTrue(zipRes.findings().stream().anyMatch(f -> f.title().contains("Zip Slip")));
        assertTrue(zipRes.findings().stream().anyMatch(f -> f.title().contains("Executable or script")));
    }

    @Test
    void geminiFallbackAndPdfGeneratorProduceValidReport() {
        GeminiAiService ai = new GeminiAiService("", "gemini-2.5-flash", "https://example.invalid", new ObjectMapper());
        var aiRes = ai.generate(
                "suspicious.eml", "RFC 5322 Email (EML)", 2048, true,
                78, RiskLabel.HIGH, 12,
                Map.of(AnalysisModule.EMAIL_FORENSICS, 85, AnalysisModule.MALWARE_TRIAGE, 20),
                List.of(), List.of(), null);

        assertNotNull(aiRes.summaryText());
        assertFalse(aiRes.summaryText().isBlank());
        assertEquals("deterministic-forensic-v1", aiRes.flowId());
        assertFalse(aiRes.keyRisks().isEmpty());
        assertTrue(aiRes.timelineGroups().containsKey("REPORT"));

        OffsetDateTime now = OffsetDateTime.now();
        AnalysisDetailDTO detail = new AnalysisDetailDTO(
                UUID.randomUUID(), UUID.randomUUID(), UUID.randomUUID(),
                "PERSONAL-TV-2026-000001", "Ashfaq Khan", "ashfaq@example.com",
                "suspicious.eml", "EML", "RFC 5322 Email (EML)", 2048L,
                "a".repeat(64), "VERIFIED_INTACT", "EMAIL", "COMPLETED",
                78, "HIGH", true, 12, now, now, now,
                new AnalysisDetailDTO.ReportInfo(UUID.randomUUID(), "RPT-2026-9999", now,
                        List.of("Automated indicators require human review.")),
                new AnalysisDetailDTO.AiSummaryInfo(aiRes.summaryText(), aiRes.keyRisks(),
                        aiRes.confidencePct(), aiRes.flowId(), now),
                List.of(new AnalysisDetailDTO.FindingItem(UUID.randomUUID(), "HIGH",
                        "SPF authentication failed", "Sender failed SPF check.", "EMAIL_FORENSICS", "SPF=FAIL")),
                List.of(new AnalysisDetailDTO.ModuleScoreItem("EMAIL_FORENSICS", 85)),
                List.of(new AnalysisDetailDTO.MetadataItem("SPF Result", "FAIL", true)),
                new AnalysisDetailDTO.EmailDetail("CEO", "ceo@bank.com", "evil@x.xyz", "Urgent",
                        "FAIL", "FAIL", "FAIL", now, List.of("from evil.host"),
                        List.of(new AnalysisDetailDTO.EmailLinkItem(UUID.randomUUID(), "http://1.2.3.4/login", "1.2.3.4", "MALICIOUS"))),
                List.of(new AnalysisDetailDTO.TimelineItem(UUID.randomUUID(), "REPORT", "Report generated",
                        "RPT-2026-9999 ready", "AI Synthesis & Reporting", now)),
                List.of(new AnalysisDetailDTO.CustodyItem(UUID.randomUUID(), "SYSTEM", "TraceVault System",
                        "SHA-256 verified intact", "a".repeat(64), now)));

        byte[] pdf = pdfGenerator.generatePdfBytes(detail);
        String pdfStr = new String(pdf, StandardCharsets.ISO_8859_1);
        assertTrue(pdfStr.startsWith("%PDF-1.4"));
        assertTrue(pdfStr.contains("RPT-2026-9999"));
        assertTrue(pdfStr.contains("SPF authentication failed"));
        assertTrue(pdfStr.trim().endsWith("%%EOF"));
    }

    private static String sha256(Path path) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        return HexFormat.of().formatHex(md.digest(Files.readAllBytes(path)));
    }
}
