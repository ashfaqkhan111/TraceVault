package com.tracevault.backend.service;

import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.stream.Collectors;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

import com.tracevault.backend.dto.AnalysisSummaryDTO;
import com.tracevault.backend.entity.Analysis;
import com.tracevault.backend.entity.Evidence;
import com.tracevault.backend.entity.InvestigationCase;
import com.tracevault.backend.entity.User;
import com.tracevault.backend.enms.AnalysisType;
import com.tracevault.backend.enms.CaseStatus;
import com.tracevault.backend.enms.EvidenceFormat;
import com.tracevault.backend.repository.AnalysisRepository;
import com.tracevault.backend.repository.InvestigationCaseRepository;
import com.tracevault.backend.repository.UserRepository;
import com.tracevault.backend.service.forensic.ForensicOrchestratorService;

/**
 * The simple "upload a file and verify it" flow used by the dashboard.
 * The frontend has no case picker, so every user gets one personal case
 * that their uploads are stored in.
 */
@Service
public class VerificationService {

    private final EvidenceService evidenceService;
    private final AnalysisService analysisService;
    private final AnalysisRepository analysisRepository;
    private final InvestigationCaseRepository caseRepository;
    private final UserRepository userRepository;
    private final ForensicOrchestratorService forensicOrchestratorService;

    public VerificationService(EvidenceService evidenceService,
                               AnalysisService analysisService,
                               AnalysisRepository analysisRepository,
                               InvestigationCaseRepository caseRepository,
                               UserRepository userRepository,
                               ForensicOrchestratorService forensicOrchestratorService) {
        this.evidenceService = evidenceService;
        this.analysisService = analysisService;
        this.analysisRepository = analysisRepository;
        this.caseRepository = caseRepository;
        this.userRepository = userRepository;
        this.forensicOrchestratorService = forensicOrchestratorService;
    }

    @Transactional
    public AnalysisSummaryDTO submit(UUID userId, MultipartFile file) {
        if (file == null || file.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Please choose a file to upload.");
        }
        EvidenceFormat format = detectFormat(file.getOriginalFilename());
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Please sign in again."));
        InvestigationCase personalCase = getOrCreatePersonalCase(user);

        // Stores the file and calculates its SHA-256 hash.
        Evidence evidence = evidenceService.uploadEvidence(
                personalCase.getCaseId(), user.getUserId(), file, format, null);

        AnalysisType type = switch (format) {
            case EML -> AnalysisType.EMAIL;
            case EXE -> AnalysisType.MALWARE;
            default -> AnalysisType.FILE;
        };
        Analysis analysis = analysisService.requestAnalysis(evidence.getEvidenceId(), user.getUserId(), type);
        Analysis completed = forensicOrchestratorService.runPipeline(analysis, user, false);
        return AnalysisSummaryDTO.from(completed);
    }

    @Transactional
    public AnalysisSummaryDTO reanalyze(UUID userId, UUID analysisId) {
        Analysis existing = analysisRepository.findById(analysisId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Analysis not found."));
        if (!existing.getRequestedBy().getUserId().equals(userId)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Analysis not found.");
        }
        User user = existing.getRequestedBy();
        Evidence evidence = existing.getEvidence();
        Analysis fresh = analysisService.requestAnalysis(
                evidence.getEvidenceId(), user.getUserId(), existing.getAnalysisType());
        Analysis completed = forensicOrchestratorService.runPipeline(fresh, user, true);
        return AnalysisSummaryDTO.from(completed);
    }

    @Transactional(readOnly = true)
    public List<AnalysisSummaryDTO> listFor(UUID userId) {
        return analysisRepository.findByRequestedBy_UserIdOrderByStartedAtDesc(userId).stream()
                .map(AnalysisSummaryDTO::from)
                .toList();
    }

    @Transactional(readOnly = true)
    public AnalysisSummaryDTO getFor(UUID userId, UUID analysisId) {
        Analysis analysis = analysisRepository.findById(analysisId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Analysis not found."));
        // Users may only see their own analyses.
        if (!analysis.getRequestedBy().getUserId().equals(userId)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Analysis not found.");
        }
        return AnalysisSummaryDTO.from(analysis);
    }

    private EvidenceFormat detectFormat(String originalName) {
        String name = originalName == null ? "" : Path.of(originalName).getFileName().toString();
        String ext = name.contains(".") ? name.substring(name.lastIndexOf('.') + 1).toUpperCase(Locale.ROOT) : "";
        String normalized = "JPEG".equals(ext) ? "JPG" : ext;
        try {
            return EvidenceFormat.valueOf(normalized);
        } catch (IllegalArgumentException e) {
            String supported = Arrays.stream(EvidenceFormat.values())
                    .map(f -> "." + f.name().toLowerCase(Locale.ROOT))
                    .collect(Collectors.joining(", "));
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    (ext.isEmpty() ? "Files without an extension" : "." + ext.toLowerCase(Locale.ROOT) + " files")
                    + " are not supported yet. Supported: " + supported + ".");
        }
    }

    private InvestigationCase getOrCreatePersonalCase(User user) {
        String caseNumber = "PERSONAL-" + user.getAccountCode();
        return caseRepository.findByCaseNumber(caseNumber).orElseGet(() -> {
            InvestigationCase personalCase = new InvestigationCase();
            personalCase.setCaseNumber(caseNumber);
            personalCase.setTitle("Personal verifications");
            personalCase.setDescription("Files uploaded from the TraceVault dashboard.");
            personalCase.setCreatedBy(user);
            personalCase.setStatus(CaseStatus.OPEN);
            return caseRepository.save(personalCase);
        });
    }
}
