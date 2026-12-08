package com.tracevault.backend.dto;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.UUID;

/**
 * Aggregated dashboard overview for the authenticated investigator.
 */
public record DashboardDTO(
        long totalSubmissions,
        long suspiciousAnalyses,
        long completedCount,
        long processingCount,
        Breakdown breakdown,
        List<AnalysisSummaryDTO> recentAnalyses,
        List<TimelinePreview> recentTimeline,
        String aiOverviewText,
        UUID latestAnalysisId
) {
    public record Breakdown(
            long emailCount,
            long fileCount,
            long malwareCount) {}

    public record TimelinePreview(
            UUID id,
            UUID evidenceId,
            String eventType,
            String title,
            String detail,
            String aiGroup,
            OffsetDateTime occurredAt) {}
}
