package com.tracevault.backend.service.forensic;

import java.time.OffsetDateTime;
import java.util.List;

import com.tracevault.backend.enms.EmailLinkVerdict;
import com.tracevault.backend.enms.EmailSignatureResult;
import com.tracevault.backend.enms.FindingModule;
import com.tracevault.backend.enms.FindingSeverity;
import com.tracevault.backend.enms.SpfResult;

/**
 * Structured internal models produced by each forensic module before persistence.
 */
public final class ForensicModels {

    private ForensicModels() {}

    public record ExtractedMetadata(String key, String value, boolean anomaly) {}

    public record DetectedFinding(
            FindingSeverity severity,
            String title,
            String description,
            FindingModule module,
            String evidenceRef) {}

    public record FileMetadataResult(
            boolean hashVerified,
            String recomputedHash,
            String formatVersion,
            String detectedSignature,
            List<ExtractedMetadata> metadataFields,
            List<DetectedFinding> findings,
            int fileForensicsScore,
            int metadataIntegrityScore,
            int checksRun) {}

    public record ExtractedEmailLink(
            String url,
            String resolvedDomain,
            EmailLinkVerdict verdict,
            String reason) {}

    public record EmailAnalysisResult(
            String fromDisplayName,
            String fromAddress,
            String replyTo,
            String subject,
            List<String> receivedHops,
            SpfResult spfResult,
            EmailSignatureResult dkimResult,
            EmailSignatureResult dmarcResult,
            OffsetDateTime sentAt,
            List<ExtractedEmailLink> links,
            List<ExtractedMetadata> extraMetadata,
            List<DetectedFinding> findings,
            int emailForensicsScore,
            int checksRun) {}

    public record MalwareTriageResult(
            double shannonEntropy,
            List<ExtractedMetadata> triageMetadata,
            List<DetectedFinding> findings,
            int malwareTriageScore,
            int checksRun) {}
}
