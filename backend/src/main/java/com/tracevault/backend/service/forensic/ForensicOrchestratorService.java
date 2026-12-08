package com.tracevault.backend.service.forensic;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.OffsetDateTime;
import java.time.Year;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import com.tracevault.backend.dto.AnalysisDetailDTO;
import com.tracevault.backend.dto.AnalysisSummaryDTO;
import com.tracevault.backend.dto.DashboardDTO;
import com.tracevault.backend.enms.AnalysisModule;
import com.tracevault.backend.enms.AnalysisStatus;
import com.tracevault.backend.enms.AnalysisType;
import com.tracevault.backend.enms.CustodyActorType;
import com.tracevault.backend.enms.EvidenceFormat;
import com.tracevault.backend.enms.FindingSeverity;
import com.tracevault.backend.enms.IntegrityStatus;
import com.tracevault.backend.enms.NotificationCategory;
import com.tracevault.backend.enms.NotificationTargetType;
import com.tracevault.backend.enms.RiskLabel;
import com.tracevault.backend.enms.TimelineEventType;
import com.tracevault.backend.entity.AiSummary;
import com.tracevault.backend.entity.Analysis;
import com.tracevault.backend.entity.CustodyEvent;
import com.tracevault.backend.entity.EmailLink;
import com.tracevault.backend.entity.EmailMessage;
import com.tracevault.backend.entity.Evidence;
import com.tracevault.backend.entity.Finding;
import com.tracevault.backend.entity.InvestigationCase;
import com.tracevault.backend.entity.MetadataField;
import com.tracevault.backend.entity.ModuleScore;
import com.tracevault.backend.entity.Report;
import com.tracevault.backend.entity.TimelineEvent;
import com.tracevault.backend.entity.User;
import com.tracevault.backend.repository.AiSummaryRepository;
import com.tracevault.backend.repository.AnalysisRepository;
import com.tracevault.backend.repository.CustodyEventRepository;
import com.tracevault.backend.repository.EmailLinkRepository;
import com.tracevault.backend.repository.EmailMessageRepository;
import com.tracevault.backend.repository.EvidenceRepository;
import com.tracevault.backend.repository.FindingRepository;
import com.tracevault.backend.repository.InvestigationCaseRepository;
import com.tracevault.backend.repository.MetadataFieldRepository;
import com.tracevault.backend.repository.ModuleScoreRepository;
import com.tracevault.backend.repository.ReportRepository;
import com.tracevault.backend.repository.TimelineEventRepository;
import com.tracevault.backend.service.AiSummaryService;
import com.tracevault.backend.service.AnalysisService;
import com.tracevault.backend.service.CustodyEventService;
import com.tracevault.backend.service.EmailLinkService;
import com.tracevault.backend.service.EmailMessageService;
import com.tracevault.backend.service.FindingService;
import com.tracevault.backend.service.MetadataFieldService;
import com.tracevault.backend.service.ModuleScoreService;
import com.tracevault.backend.service.NotificationService;
import com.tracevault.backend.service.ReportService;
import com.tracevault.backend.service.TimelineEventService;
import com.tracevault.backend.service.forensic.ForensicModels.DetectedFinding;
import com.tracevault.backend.service.forensic.ForensicModels.EmailAnalysisResult;
import com.tracevault.backend.service.forensic.ForensicModels.ExtractedEmailLink;
import com.tracevault.backend.service.forensic.ForensicModels.ExtractedMetadata;
import com.tracevault.backend.service.forensic.ForensicModels.FileMetadataResult;
import com.tracevault.backend.service.forensic.ForensicModels.MalwareTriageResult;

import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;

/**
 * Coordinates TraceVault's end-to-end automated forensic investigation pipeline:
 * integrity verification, metadata extraction, email forensics, malware triage,
 * Gemini AI summarization, chain of custody, investigation timeline, PDF report,
 * and investigator notification.
 */
@Service
public class ForensicOrchestratorService {

    private static final Logger log = LoggerFactory.getLogger(ForensicOrchestratorService.class);
    private static final SecureRandom RANDOM = new SecureRandom();

    private final FileMetadataAnalyzer fileMetadataAnalyzer;
    private final EmailForensicsAnalyzer emailForensicsAnalyzer;
    private final MalwareTriageAnalyzer malwareTriageAnalyzer;
    private final GeminiAiService geminiAiService;
    private final PdfReportGenerator pdfReportGenerator;
    private final ObjectMapper objectMapper;

    private final EvidenceRepository evidenceRepository;
    private final AnalysisRepository analysisRepository;
    private final AnalysisService analysisService;
    private final MetadataFieldService metadataFieldService;
    private final MetadataFieldRepository metadataFieldRepository;
    private final EmailMessageService emailMessageService;
    private final EmailMessageRepository emailMessageRepository;
    private final EmailLinkService emailLinkService;
    private final EmailLinkRepository emailLinkRepository;
    private final FindingService findingService;
    private final FindingRepository findingRepository;
    private final ModuleScoreService moduleScoreService;
    private final ModuleScoreRepository moduleScoreRepository;
    private final AiSummaryService aiSummaryService;
    private final AiSummaryRepository aiSummaryRepository;
    private final CustodyEventService custodyEventService;
    private final CustodyEventRepository custodyEventRepository;
    private final TimelineEventService timelineEventService;
    private final TimelineEventRepository timelineEventRepository;
    private final ReportService reportService;
    private final ReportRepository reportRepository;
    private final NotificationService notificationService;
    private final InvestigationCaseRepository caseRepository;
    private final Path reportsDirectory;

    public ForensicOrchestratorService(
            FileMetadataAnalyzer fileMetadataAnalyzer,
            EmailForensicsAnalyzer emailForensicsAnalyzer,
            MalwareTriageAnalyzer malwareTriageAnalyzer,
            GeminiAiService geminiAiService,
            PdfReportGenerator pdfReportGenerator,
            ObjectMapper objectMapper,
            EvidenceRepository evidenceRepository,
            AnalysisRepository analysisRepository,
            AnalysisService analysisService,
            MetadataFieldService metadataFieldService,
            MetadataFieldRepository metadataFieldRepository,
            EmailMessageService emailMessageService,
            EmailMessageRepository emailMessageRepository,
            EmailLinkService emailLinkService,
            EmailLinkRepository emailLinkRepository,
            FindingService findingService,
            FindingRepository findingRepository,
            ModuleScoreService moduleScoreService,
            ModuleScoreRepository moduleScoreRepository,
            AiSummaryService aiSummaryService,
            AiSummaryRepository aiSummaryRepository,
            CustodyEventService custodyEventService,
            CustodyEventRepository custodyEventRepository,
            TimelineEventService timelineEventService,
            TimelineEventRepository timelineEventRepository,
            ReportService reportService,
            ReportRepository reportRepository,
            NotificationService notificationService,
            InvestigationCaseRepository caseRepository,
            @Value("${tracevault.reports.storage-dir:${java.io.tmpdir}/tracevault-reports}") String reportsDir) {
        this.fileMetadataAnalyzer = fileMetadataAnalyzer;
        this.emailForensicsAnalyzer = emailForensicsAnalyzer;
        this.malwareTriageAnalyzer = malwareTriageAnalyzer;
        this.geminiAiService = geminiAiService;
        this.pdfReportGenerator = pdfReportGenerator;
        this.objectMapper = objectMapper;
        this.evidenceRepository = evidenceRepository;
        this.analysisRepository = analysisRepository;
        this.analysisService = analysisService;
        this.metadataFieldService = metadataFieldService;
        this.metadataFieldRepository = metadataFieldRepository;
        this.emailMessageService = emailMessageService;
        this.emailMessageRepository = emailMessageRepository;
        this.emailLinkService = emailLinkService;
        this.emailLinkRepository = emailLinkRepository;
        this.findingService = findingService;
        this.findingRepository = findingRepository;
        this.moduleScoreService = moduleScoreService;
        this.moduleScoreRepository = moduleScoreRepository;
        this.aiSummaryService = aiSummaryService;
        this.aiSummaryRepository = aiSummaryRepository;
        this.custodyEventService = custodyEventService;
        this.custodyEventRepository = custodyEventRepository;
        this.timelineEventService = timelineEventService;
        this.timelineEventRepository = timelineEventRepository;
        this.reportService = reportService;
        this.reportRepository = reportRepository;
        this.notificationService = notificationService;
        this.caseRepository = caseRepository;
        this.reportsDirectory = Path.of(reportsDir).toAbsolutePath().normalize();
    }

    public record PdfFilePayload(String fileName, byte[] bytes) {}

    @Transactional
    public Analysis runPipeline(Analysis analysis, User actor, boolean isReanalysis) {
        Evidence evidence = analysis.getEvidence();
        InvestigationCase invCase = evidence.getInvestigationCase();
        Path filePath = Path.of(evidence.getStoragePath());

        try {
            // 1. Custody & intake timeline
            if (!isReanalysis) {
                custodyEventService.appendAutomatedEvent(
                        evidence, CustodyActorType.USER, actor,
                        "Collected and uploaded evidence (" + evidence.getFileName() + ")",
                        evidence.getSha256Hash());
            } else {
                custodyEventService.appendAutomatedEvent(
                        evidence, CustodyActorType.USER, actor,
                        "Requested forensic re-analysis",
                        evidence.getSha256Hash());
            }

            // 2. File Metadata & Integrity Verification
            FileMetadataResult fileRes = fileMetadataAnalyzer.analyze(
                    filePath, evidence.getFormat(), evidence.getSha256Hash());
            evidence.setFormatVersion(fileRes.formatVersion());
            evidence.setIntegrityStatus(fileRes.hashVerified()
                    ? IntegrityStatus.VERIFIED_INTACT
                    : IntegrityStatus.MISMATCH_DETECTED);
            evidenceRepository.save(evidence);

            custodyEventService.appendAutomatedEvent(
                    evidence, CustodyActorType.SYSTEM, null,
                    fileRes.hashVerified()
                            ? "SHA-256 hash verified intact against stored original"
                            : "WARNING: SHA-256 integrity mismatch detected on disk",
                    fileRes.recomputedHash() != null ? fileRes.recomputedHash() : evidence.getSha256Hash());

            // 3. Email Forensics (for EML artifacts)
            EmailAnalysisResult emailRes = null;
            if (evidence.getFormat() == EvidenceFormat.EML) {
                emailRes = emailForensicsAnalyzer.analyze(filePath);
                persistEmailArtifacts(evidence, emailRes);
            }

            // 4. Malware & Trojan Triage
            MalwareTriageResult malwareRes = malwareTriageAnalyzer.analyze(
                    filePath, evidence.getFileName(), evidence.getFormat());

            // 5. Persist extracted metadata fields (if none exist yet for this evidence)
            List<ExtractedMetadata> combinedMetadata = new ArrayList<>(fileRes.metadataFields());
            if (emailRes != null) {
                combinedMetadata.addAll(emailRes.extraMetadata());
            }
            combinedMetadata.addAll(malwareRes.triageMetadata());

            if (metadataFieldRepository.countByEvidence_EvidenceId(evidence.getEvidenceId()) == 0
                    && !combinedMetadata.isEmpty()) {
                List<MetadataFieldService.MetadataFieldInput> metaInputs = combinedMetadata.stream()
                        .map(m -> new MetadataFieldService.MetadataFieldInput(m.key(), m.value(), m.anomaly()))
                        .toList();
                metadataFieldService.addFields(evidence.getEvidenceId(), metaInputs);
            }

            // 6. Combine & persist Findings sorted HIGH -> MEDIUM -> LOW
            List<DetectedFinding> allFindings = new ArrayList<>();
            allFindings.addAll(fileRes.findings());
            if (emailRes != null) {
                allFindings.addAll(emailRes.findings());
            }
            allFindings.addAll(malwareRes.findings());
            allFindings.sort(Comparator.comparingInt(f -> severityRank(f.severity())));

            for (DetectedFinding df : allFindings) {
                findingService.create(analysis.getAnalysisId(), new FindingService.FindingInput(
                        df.severity(), df.title(), df.description(), df.module(), df.evidenceRef()));
            }

            // 7. Compute & persist Module Scores + Overall Risk Score
            Map<AnalysisModule, Integer> scoresMap = new LinkedHashMap<>();
            scoresMap.put(AnalysisModule.FILE_FORENSICS, fileRes.fileForensicsScore());
            scoresMap.put(AnalysisModule.METADATA_INTEGRITY, fileRes.metadataIntegrityScore());
            scoresMap.put(AnalysisModule.MALWARE_TRIAGE, malwareRes.malwareTriageScore());
            if (emailRes != null) {
                scoresMap.put(AnalysisModule.EMAIL_FORENSICS, emailRes.emailForensicsScore());
            }

            List<ModuleScoreService.ModuleScoreInput> scoreInputs = scoresMap.entrySet().stream()
                    .map(e -> new ModuleScoreService.ModuleScoreInput(e.getKey(), e.getValue()))
                    .toList();
            moduleScoreService.saveScores(analysis.getAnalysisId(), scoreInputs);

            int overallRisk = computeOverallRisk(scoresMap, allFindings);
            RiskLabel riskLabel = toRiskLabel(overallRisk);
            int totalChecks = fileRes.checksRun() + malwareRes.checksRun()
                    + (emailRes != null ? emailRes.checksRun() : 0);

            // Refine analysis type if malware triage is the primary driver on non-email files
            if (evidence.getFormat() == EvidenceFormat.EXE
                    || (evidence.getFormat() != EvidenceFormat.EML && malwareRes.malwareTriageScore() > fileRes.fileForensicsScore()
                    && malwareRes.malwareTriageScore() >= 40)) {
                analysis.setAnalysisType(AnalysisType.MALWARE);
                analysisRepository.save(analysis);
            }

            // 8. Generate AI Summary & AI Timeline Groupings (Gemini + grounded fallback)
            GeminiAiService.AiGenerationResult aiResult = geminiAiService.generate(
                    evidence.getFileName(),
                    fileRes.formatVersion(),
                    evidence.getFileSizeBytes(),
                    fileRes.hashVerified(),
                    overallRisk,
                    riskLabel,
                    totalChecks,
                    scoresMap,
                    allFindings,
                    combinedMetadata,
                    emailRes);

            aiSummaryService.create(analysis.getAnalysisId(), new AiSummaryService.AiSummaryInput(
                    aiResult.summaryText(),
                    aiResult.keyRisks(),
                    aiResult.confidencePct(),
                    aiResult.flowId()));

            // 9. Complete Analysis
            analysis = analysisService.completeAnalysis(
                    analysis.getAnalysisId(),
                    new AnalysisService.AnalysisResultInput(overallRisk, riskLabel, fileRes.hashVerified(), totalChecks));

            // 10. Record Chain of Custody (AI) & Investigation Timeline Events
            custodyEventService.appendAutomatedEvent(
                    evidence, CustodyActorType.AI, null,
                    "Automated forensic modules and AI summary completed (risk " + overallRisk + "/100)",
                    fileRes.recomputedHash() != null ? fileRes.recomputedHash() : evidence.getSha256Hash());

            OffsetDateTime now = OffsetDateTime.now();
            Map<String, String> groups = aiResult.timelineGroups();
            long anomalyCount = combinedMetadata.stream().filter(ExtractedMetadata::anomaly).count();
            String reportCode = generateReportCode();

            timelineEventService.append(invCase.getCaseId(), new TimelineEventService.TimelineEventInput(
                    evidence.getEvidenceId(), TimelineEventType.UPLOAD,
                    isReanalysis ? "Re-analysis initiated" : "Evidence uploaded",
                    evidence.getFileName() + " submitted by " + actor.getFullName(),
                    now.minusSeconds(4), groups.getOrDefault("UPLOAD", "Collection & Intake")));

            timelineEventService.append(invCase.getCaseId(), new TimelineEventService.TimelineEventInput(
                    evidence.getEvidenceId(), TimelineEventType.HASH,
                    fileRes.hashVerified() ? "SHA-256 hash verified intact" : "SHA-256 hash mismatch detected",
                    "Digest " + shortHash(evidence.getSha256Hash()) + " sealed in chain of custody",
                    now.minusSeconds(3), groups.getOrDefault("HASH", "Integrity Sealing")));

            timelineEventService.append(invCase.getCaseId(), new TimelineEventService.TimelineEventInput(
                    evidence.getEvidenceId(), TimelineEventType.METADATA,
                    emailRes != null ? "Email & file metadata extracted" : "File metadata extracted",
                    combinedMetadata.size() + " fields inspected, " + anomalyCount + " anomaly indicator(s) flagged",
                    now.minusSeconds(2), groups.getOrDefault("METADATA", "Metadata & Structural Inspection")));

            timelineEventService.append(invCase.getCaseId(), new TimelineEventService.TimelineEventInput(
                    evidence.getEvidenceId(), TimelineEventType.TRIAGE,
                    "Malware & indicator triage completed",
                    allFindings.size() + " total finding(s) recorded (risk score " + overallRisk + "/100)",
                    now.minusSeconds(1), groups.getOrDefault("TRIAGE", "Threat & Malware Triage")));

            timelineEventService.append(invCase.getCaseId(), new TimelineEventService.TimelineEventInput(
                    evidence.getEvidenceId(), TimelineEventType.REPORT,
                    "AI summary and PDF report generated",
                    "Report " + reportCode + " generated via " + aiResult.flowId(),
                    now, groups.getOrDefault("REPORT", "AI Synthesis & Reporting")));

            // 11. Build Limitations & Generate PDF Report on disk
            List<String> limitations = buildLimitations(evidence.getFormat(), aiResult.extraLimitations());
            Path pdfPath = reportsDirectory.resolve(reportCode + ".pdf");
            reportService.create(analysis.getAnalysisId(), new ReportService.ReportInput(
                    reportCode, limitations, pdfPath.toString()));

            AnalysisDetailDTO fullDetail = buildDetailDto(analysis);
            pdfReportGenerator.writePdfToDisk(reportsDirectory, reportCode, fullDetail);

            // 12. Notify user
            boolean suspicious = overallRisk >= 50 || !allFindings.isEmpty();
            notificationService.createNotification(
                    actor.getUserId(),
                    overallRisk >= 50 ? NotificationCategory.SECURITY : NotificationCategory.VERIFICATION,
                    overallRisk >= 50 ? "Suspicious indicators detected" : "Verification completed",
                    evidence.getFileName() + " finished analysis with risk score " + overallRisk + "/100 ("
                            + allFindings.size() + " finding" + (allFindings.size() == 1 ? "" : "s")
                            + "). Report " + reportCode + " is ready.",
                    suspicious ? "View Findings" : "View Report",
                    NotificationTargetType.REPORT,
                    analysis.getAnalysisId());

            return analysis;
        } catch (Exception e) {
            log.error("Forensic analysis pipeline failed for analysis {}", analysis.getAnalysisId(), e);
            try {
                if (analysis.getStatus() == AnalysisStatus.PROCESSING) {
                    analysisService.failAnalysis(analysis.getAnalysisId());
                }
            } catch (Exception ignored) {
            }
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR,
                    "Forensic analysis failed: " + e.getMessage());
        }
    }

    @Transactional(readOnly = true)
    public AnalysisDetailDTO getAnalysisDetail(UUID userId, UUID analysisId) {
        Analysis analysis = loadOwnedAnalysis(userId, analysisId);
        return buildDetailDto(analysis);
    }

    @Transactional(readOnly = true)
    public PdfFilePayload getReportPdf(UUID userId, UUID analysisId) {
        Analysis analysis = loadOwnedAnalysis(userId, analysisId);
        AnalysisDetailDTO detail = buildDetailDto(analysis);
        String baseName = detail.report() != null && detail.report().reportCode() != null
                ? detail.report().reportCode()
                : "TraceVault-Report-" + analysisId.toString().substring(0, 8);

        List<Report> reports = reportRepository.findByAnalysis_AnalysisIdOrderByGeneratedAtDesc(analysisId);
        if (!reports.isEmpty()) {
            Path existing = Path.of(reports.get(0).getPdfPath());
            if (Files.isRegularFile(existing)) {
                try {
                    return new PdfFilePayload(baseName + ".pdf", Files.readAllBytes(existing));
                } catch (IOException e) {
                    log.warn("Could not read cached PDF {}, regenerating on the fly", existing);
                }
            }
        }
        return new PdfFilePayload(baseName + ".pdf", pdfReportGenerator.generatePdfBytes(detail));
    }

    @Transactional(readOnly = true)
    public DashboardDTO getDashboard(UUID userId) {
        List<Analysis> all = analysisRepository.findByRequestedBy_UserIdOrderByStartedAtDesc(userId);
        long total = all.size();
        long suspicious = all.stream()
                .filter(a -> a.getRiskScore() != null && a.getRiskScore() >= 30)
                .count();
        long completed = all.stream().filter(a -> a.getStatus() == AnalysisStatus.COMPLETED).count();
        long processing = all.stream().filter(a -> a.getStatus() == AnalysisStatus.PROCESSING).count();

        long emailCount = all.stream().filter(a -> a.getAnalysisType() == AnalysisType.EMAIL).count();
        long fileCount = all.stream().filter(a -> a.getAnalysisType() == AnalysisType.FILE).count();
        long malwareCount = all.stream().filter(a -> a.getAnalysisType() == AnalysisType.MALWARE).count();

        List<AnalysisSummaryDTO> recent = all.stream()
                .limit(6)
                .map(AnalysisSummaryDTO::from)
                .toList();

        List<DashboardDTO.TimelinePreview> recentTimeline = new ArrayList<>();
        if (!all.isEmpty()) {
            UUID caseId = all.get(0).getEvidence().getInvestigationCase().getCaseId();
            List<TimelineEvent> events = timelineEventRepository
                    .findByInvestigationCase_CaseIdOrderByOccurredAtAscTimelineEventIdAsc(caseId);
            int start = Math.max(0, events.size() - 6);
            for (int i = events.size() - 1; i >= start; i--) {
                TimelineEvent e = events.get(i);
                recentTimeline.add(new DashboardDTO.TimelinePreview(
                        e.getTimelineEventId(),
                        e.getEvidence() == null ? null : e.getEvidence().getEvidenceId(),
                        e.getEventType().name(),
                        e.getTitle(),
                        e.getDetail(),
                        e.getAiGroup(),
                        e.getOccurredAt()));
            }
        }

        UUID latestId = all.isEmpty() ? null : all.get(0).getAnalysisId();
        String aiOverview;
        if (total == 0) {
            aiOverview = "No evidence files have been submitted yet. Upload a PDF, email (.eml), image, archive, or executable to start your first forensic investigation.";
        } else {
            aiOverview = suspicious + " of " + total + " submission" + (total == 1 ? "" : "s")
                    + " contain elevated risk indicators (" + emailCount + " email, "
                    + fileCount + " file, " + malwareCount + " malware triage). "
                    + "Review flagged findings and verify SHA-256 chain of custody before finalizing reports.";
        }

        return new DashboardDTO(
                total,
                suspicious,
                completed,
                processing,
                new DashboardDTO.Breakdown(emailCount, fileCount, malwareCount),
                recent,
                recentTimeline,
                aiOverview,
                latestId);
    }

    private Analysis loadOwnedAnalysis(UUID userId, UUID analysisId) {
        Analysis analysis = analysisRepository.findById(analysisId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Analysis not found."));
        if (!analysis.getRequestedBy().getUserId().equals(userId)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Analysis not found.");
        }
        return analysis;
    }

    private AnalysisDetailDTO buildDetailDto(Analysis analysis) {
        Evidence evidence = analysis.getEvidence();
        InvestigationCase invCase = evidence.getInvestigationCase();
        User analyst = analysis.getRequestedBy();

        List<Report> reports = reportRepository.findByAnalysis_AnalysisIdOrderByGeneratedAtDesc(analysis.getAnalysisId());
        AnalysisDetailDTO.ReportInfo reportInfo = reports.isEmpty() ? null : new AnalysisDetailDTO.ReportInfo(
                reports.get(0).getReportId(),
                reports.get(0).getReportCode(),
                reports.get(0).getGeneratedAt(),
                new ArrayList<>(reports.get(0).getLimitations()));

        AnalysisDetailDTO.AiSummaryInfo aiInfo = aiSummaryRepository.findByAnalysis_AnalysisId(analysis.getAnalysisId())
                .map(s -> new AnalysisDetailDTO.AiSummaryInfo(
                        s.getSummaryText(),
                        new ArrayList<>(s.getKeyRisks()),
                        s.getConfidencePct(),
                        s.getFlowId(),
                        s.getGeneratedAt()))
                .orElse(null);

        List<AnalysisDetailDTO.FindingItem> findings = findingRepository
                .findByAnalysis_AnalysisIdOrderBySeverityAsc(analysis.getAnalysisId()).stream()
                .sorted(Comparator.comparingInt(f -> severityRank(f.getSeverity())))
                .map(f -> new AnalysisDetailDTO.FindingItem(
                        f.getFindingId(),
                        f.getSeverity().name(),
                        f.getTitle(),
                        f.getDescription(),
                        f.getModule().name(),
                        f.getEvidenceRef()))
                .toList();

        List<AnalysisDetailDTO.ModuleScoreItem> moduleScores = moduleScoreRepository
                .findByAnalysis_AnalysisIdOrderById_ModuleAsc(analysis.getAnalysisId()).stream()
                .map(ms -> new AnalysisDetailDTO.ModuleScoreItem(ms.getModule().name(), ms.getScore()))
                .toList();

        List<AnalysisDetailDTO.MetadataItem> metadataItems = metadataFieldRepository
                .findByEvidence_EvidenceIdOrderByFieldKeyAsc(evidence.getEvidenceId()).stream()
                .map(mf -> new AnalysisDetailDTO.MetadataItem(mf.getFieldKey(), mf.getFieldValue(), mf.isAnomaly()))
                .toList();

        AnalysisDetailDTO.EmailDetail emailDetail = emailMessageRepository
                .findByEvidence_EvidenceId(evidence.getEvidenceId())
                .map(em -> {
                    List<AnalysisDetailDTO.EmailLinkItem> links = emailLinkRepository
                            .findByEmailMessage_EmailIdOrderByLinkIdAsc(em.getEmailId()).stream()
                            .map(l -> new AnalysisDetailDTO.EmailLinkItem(
                                    l.getLinkId(), l.getUrl(), l.getResolvedDomain(), l.getVerdict().name()))
                            .toList();
                    return new AnalysisDetailDTO.EmailDetail(
                            em.getFromDisplayName(),
                            em.getFromAddress(),
                            em.getReplyTo(),
                            em.getSubject(),
                            em.getSpfResult().name(),
                            em.getDkimResult().name(),
                            em.getDmarcResult().name(),
                            em.getSentAt(),
                            parseHopsJson(em.getReceivedHops()),
                            links);
                })
                .orElse(null);

        List<AnalysisDetailDTO.TimelineItem> timeline = timelineEventRepository
                .findByInvestigationCase_CaseIdOrderByOccurredAtAscTimelineEventIdAsc(invCase.getCaseId()).stream()
                .filter(t -> t.getEvidence() != null && t.getEvidence().getEvidenceId().equals(evidence.getEvidenceId()))
                .map(t -> new AnalysisDetailDTO.TimelineItem(
                        t.getTimelineEventId(),
                        t.getEventType().name(),
                        t.getTitle(),
                        t.getDetail(),
                        t.getAiGroup(),
                        t.getOccurredAt()))
                .toList();

        List<AnalysisDetailDTO.CustodyItem> custody = custodyEventRepository
                .findByEvidence_EvidenceIdOrderByOccurredAtAsc(evidence.getEvidenceId()).stream()
                .map(c -> new AnalysisDetailDTO.CustodyItem(
                        c.getCustodyEventId(),
                        c.getActorType().name(),
                        resolveActorName(c),
                        c.getAction(),
                        c.getHashAtEvent(),
                        c.getOccurredAt()))
                .toList();

        return new AnalysisDetailDTO(
                analysis.getAnalysisId(),
                evidence.getEvidenceId(),
                invCase.getCaseId(),
                invCase.getCaseNumber(),
                analyst.getFullName(),
                analyst.getEmail(),
                evidence.getFileName(),
                evidence.getFormat().name(),
                evidence.getFormatVersion(),
                evidence.getFileSizeBytes(),
                evidence.getSha256Hash(),
                evidence.getIntegrityStatus().name(),
                analysis.getAnalysisType().name(),
                analysis.getStatus().name(),
                analysis.getRiskScore(),
                analysis.getRiskLabel() == null ? null : analysis.getRiskLabel().name(),
                analysis.getHashVerified(),
                analysis.getChecksCount() == null ? 0 : analysis.getChecksCount(),
                evidence.getUploadedAt(),
                analysis.getStartedAt(),
                analysis.getCompletedAt(),
                reportInfo,
                aiInfo,
                findings,
                moduleScores,
                metadataItems,
                emailDetail,
                timeline,
                custody);
    }

    private void persistEmailArtifacts(Evidence evidence, EmailAnalysisResult emailRes) {
        String hopsJson;
        try {
            hopsJson = objectMapper.writeValueAsString(emailRes.receivedHops());
        } catch (Exception e) {
            hopsJson = "[]";
        }
        EmailMessageService.EmailMessageInput input = new EmailMessageService.EmailMessageInput(
                emailRes.fromDisplayName(),
                emailRes.fromAddress(),
                emailRes.replyTo(),
                emailRes.subject(),
                hopsJson,
                emailRes.spfResult(),
                emailRes.dkimResult(),
                emailRes.dmarcResult(),
                emailRes.sentAt());

        EmailMessage saved;
        if (emailMessageRepository.findByEvidence_EvidenceId(evidence.getEvidenceId()).isPresent()) {
            saved = emailMessageService.update(evidence.getEvidenceId(), input);
        } else {
            saved = emailMessageService.create(evidence.getEvidenceId(), input);
            for (ExtractedEmailLink link : emailRes.links()) {
                emailLinkService.create(saved.getEmailId(), new EmailLinkService.EmailLinkInput(
                        link.url(), link.resolvedDomain(), link.verdict()));
            }
        }
    }

    private List<String> parseHopsJson(String hopsJson) {
        if (hopsJson == null || hopsJson.isBlank()) return List.of();
        try {
            return objectMapper.readValue(hopsJson, new TypeReference<List<String>>() {});
        } catch (Exception e) {
            return List.of(hopsJson);
        }
    }

    private String resolveActorName(CustodyEvent c) {
        if (c.getActorType() == CustodyActorType.USER && c.getActorUser() != null) {
            return c.getActorUser().getFullName();
        }
        return c.getActorType() == CustodyActorType.AI ? "TraceVault AI" : "TraceVault System";
    }

    private int computeOverallRisk(Map<AnalysisModule, Integer> scores, List<DetectedFinding> findings) {
        int maxModule = scores.values().stream().mapToInt(Integer::intValue).max().orElse(0);
        double avgModule = scores.values().stream().mapToInt(Integer::intValue).average().orElse(0.0);
        long high = findings.stream().filter(f -> f.severity() == FindingSeverity.HIGH).count();
        long med = findings.stream().filter(f -> f.severity() == FindingSeverity.MEDIUM).count();
        int weighted = (int) Math.round(maxModule * 0.65 + avgModule * 0.35 + Math.min(20, high * 8 + med * 3));
        if (findings.isEmpty() && maxModule == 0) {
            return 5; // Baseline minimal risk when all checks pass cleanly
        }
        return Math.max(0, Math.min(100, weighted));
    }

    private RiskLabel toRiskLabel(int score) {
        if (score >= 75) return RiskLabel.HIGH;
        if (score >= 50) return RiskLabel.MEDIUM_HIGH;
        if (score >= 25) return RiskLabel.MEDIUM;
        return RiskLabel.LOW;
    }

    private int severityRank(FindingSeverity severity) {
        return switch (severity) {
            case HIGH -> 0;
            case MEDIUM -> 1;
            case LOW -> 2;
        };
    }

    private List<String> buildLimitations(EvidenceFormat format, List<String> extra) {
        List<String> list = new ArrayList<>();
        list.add("Findings are automated forensic indicators, not definitive proof. A qualified examiner should review them before formal or legal use.");
        list.add("A matching SHA-256 hash verifies that the file was not modified after upload to TraceVault; it does not prove authenticity prior to acquisition.");
        list.add("The AI summary is generated strictly from recorded metadata and findings and may omit nuances; verify against the raw fields above.");
        list.add("Static analysis does not execute uploaded files in a sandbox; runtime-only malware behavior requires dynamic analysis.");
        if (format == EvidenceFormat.PDF || format == EvidenceFormat.JPG || format == EvidenceFormat.DOCX) {
            list.add("Document and image metadata timestamps can be altered by authoring software and should be corroborated with external logs.");
        }
        if (extra != null) {
            list.addAll(extra);
        }
        return list;
    }

    private String generateReportCode() {
        String code;
        do {
            code = String.format(Locale.ROOT, "RPT-%d-%04d", Year.now().getValue(), RANDOM.nextInt(10_000));
        } while (reportRepository.existsByReportCode(code));
        return code;
    }

    private String shortHash(String hash) {
        if (hash == null || hash.length() < 14) return String.valueOf(hash);
        return hash.substring(0, 8) + "..." + hash.substring(hash.length() - 6);
    }
}
