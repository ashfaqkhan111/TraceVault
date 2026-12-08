package com.tracevault.backend.dto;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.UUID;

/**
 * Full forensic report view for a single analysis, scoped to the authenticated owner.
 */
public record AnalysisDetailDTO(
        UUID id,
        UUID evidenceId,
        UUID caseId,
        String caseNumber,
        String analystName,
        String analystEmail,
        String fileName,
        String format,
        String formatVersion,
        long fileSizeBytes,
        String sha256Hash,
        String integrityStatus,
        String analysisType,
        String status,
        Integer riskScore,
        String riskLabel,
        Boolean hashVerified,
        Integer checksCount,
        OffsetDateTime uploadedAt,
        OffsetDateTime startedAt,
        OffsetDateTime completedAt,
        ReportInfo report,
        AiSummaryInfo aiSummary,
        List<FindingItem> findings,
        List<ModuleScoreItem> moduleScores,
        List<MetadataItem> metadataFields,
        EmailDetail email,
        List<TimelineItem> timeline,
        List<CustodyItem> custody
) {
    public record ReportInfo(
            UUID reportId,
            String reportCode,
            OffsetDateTime generatedAt,
            List<String> limitations) {}

    public record AiSummaryInfo(
            String summaryText,
            List<String> keyRisks,
            int confidencePct,
            String flowId,
            OffsetDateTime generatedAt) {}

    public record FindingItem(
            UUID id,
            String severity,
            String title,
            String description,
            String module,
            String evidenceRef) {}

    public record ModuleScoreItem(
            String module,
            int score) {}

    public record MetadataItem(
            String key,
            String value,
            boolean anomaly) {}

    public record EmailLinkItem(
            UUID id,
            String url,
            String resolvedDomain,
            String verdict) {}

    public record EmailDetail(
            String fromDisplayName,
            String fromAddress,
            String replyTo,
            String subject,
            String spfResult,
            String dkimResult,
            String dmarcResult,
            OffsetDateTime sentAt,
            List<String> receivedHops,
            List<EmailLinkItem> links) {}

    public record TimelineItem(
            UUID id,
            String eventType,
            String title,
            String detail,
            String aiGroup,
            OffsetDateTime occurredAt) {}

    public record CustodyItem(
            UUID id,
            String actorType,
            String actorName,
            String action,
            String hashAtEvent,
            OffsetDateTime occurredAt) {}
}
