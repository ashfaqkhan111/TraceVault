package com.tracevault.backend.dto;

import java.time.OffsetDateTime;
import java.util.UUID;

import com.tracevault.backend.entity.Analysis;
import com.tracevault.backend.entity.Evidence;

/**
 * What the frontend sees for one uploaded file + its analysis.
 * (Returning the entities directly would also send the user's password hash.)
 */
public record AnalysisSummaryDTO(
    UUID id,
    UUID evidenceId,
    String fileName,
    String format,
    long fileSizeBytes,
    String sha256Hash,
    String integrityStatus,
    String analysisType,
    String status,
    Integer riskScore,
    String riskLabel,
    OffsetDateTime startedAt,
    OffsetDateTime completedAt
) {
    public static AnalysisSummaryDTO from(Analysis analysis) {
        Evidence evidence = analysis.getEvidence();
        return new AnalysisSummaryDTO(
            analysis.getAnalysisId(),
            evidence.getEvidenceId(),
            evidence.getFileName(),
            evidence.getFormat().name(),
            evidence.getFileSizeBytes(),
            evidence.getSha256Hash(),
            evidence.getIntegrityStatus().name(),
            analysis.getAnalysisType().name(),
            analysis.getStatus().name(),
            analysis.getRiskScore(),
            analysis.getRiskLabel() == null ? null : analysis.getRiskLabel().name(),
            analysis.getStartedAt(),
            analysis.getCompletedAt()
        );
    }
}
