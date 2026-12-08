package com.tracevault.backend.controller;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import com.tracevault.backend.dto.AnalysisDetailDTO;
import com.tracevault.backend.dto.AnalysisSummaryDTO;
import com.tracevault.backend.dto.DashboardDTO;
import com.tracevault.backend.entity.Analysis;
import com.tracevault.backend.entity.User;
import com.tracevault.backend.enms.AnalysisType;
import com.tracevault.backend.service.AnalysisService;
import com.tracevault.backend.service.AnalysisService.AnalysisResultInput;
import com.tracevault.backend.service.UserService;
import com.tracevault.backend.service.VerificationService;
import com.tracevault.backend.service.forensic.ForensicOrchestratorService;

@RestController
@RequestMapping("/api")
public class AnalysisController {
    private final AnalysisService analysisService;
    private final VerificationService verificationService;
    private final UserService userService;
    private final ForensicOrchestratorService forensicOrchestratorService;

    public AnalysisController(AnalysisService analysisService,
                              VerificationService verificationService,
                              UserService userService,
                              ForensicOrchestratorService forensicOrchestratorService) {
        this.analysisService = analysisService;
        this.verificationService = verificationService;
        this.userService = userService;
        this.forensicOrchestratorService = forensicOrchestratorService;
    }

    /* ---------- Used by the frontend (dashboard, upload, history, report) ---------- */

    /** Aggregated live overview for the signed-in investigator's dashboard. */
    @GetMapping("/dashboard")
    public DashboardDTO dashboard(Authentication authentication) {
        User user = userService.getUserByEmail(authentication.getName());
        return forensicOrchestratorService.getDashboard(user.getUserId());
    }

    /** Upload a file: stores it, hashes it, runs full forensic + AI pipeline and generates a PDF report. */
    @PostMapping(value = "/analyses", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    public ResponseEntity<AnalysisSummaryDTO> submit(@RequestParam("file") MultipartFile file,
                                                     Authentication authentication) {
        User user = userService.getUserByEmail(authentication.getName());
        return ResponseEntity.status(HttpStatus.CREATED).body(verificationService.submit(user.getUserId(), file));
    }

    /** The signed-in user's analyses, newest first. */
    @GetMapping("/analyses")
    public Map<String, Object> myAnalyses(Authentication authentication) {
        User user = userService.getUserByEmail(authentication.getName());
        List<AnalysisSummaryDTO> items = verificationService.listFor(user.getUserId());
        return Map.of("items", items, "total", items.size());
    }

    @GetMapping("/analyses/{analysisId}")
    public AnalysisSummaryDTO getAnalysis(@PathVariable UUID analysisId, Authentication authentication) {
        User user = userService.getUserByEmail(authentication.getName());
        return verificationService.getFor(user.getUserId(), analysisId);
    }

    /** Complete forensic report details (findings, metadata, email, AI summary, timeline, custody, limitations). */
    @GetMapping("/analyses/{analysisId}/detail")
    public AnalysisDetailDTO getAnalysisDetail(@PathVariable UUID analysisId, Authentication authentication) {
        User user = userService.getUserByEmail(authentication.getName());
        return forensicOrchestratorService.getAnalysisDetail(user.getUserId(), analysisId);
    }

    /** Download the generated PDF forensic report for this analysis. */
    @GetMapping(value = "/analyses/{analysisId}/report/pdf", produces = MediaType.APPLICATION_PDF_VALUE)
    public ResponseEntity<byte[]> downloadReportPdf(@PathVariable UUID analysisId, Authentication authentication) {
        User user = userService.getUserByEmail(authentication.getName());
        ForensicOrchestratorService.PdfFilePayload payload =
                forensicOrchestratorService.getReportPdf(user.getUserId(), analysisId);
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_PDF);
        headers.setContentDisposition(ContentDisposition.attachment().filename(payload.fileName()).build());
        return new ResponseEntity<>(payload.bytes(), headers, HttpStatus.OK);
    }

    /** Re-run the automated forensic pipeline on an existing uploaded evidence file. */
    @PostMapping("/analyses/{analysisId}/reanalyze")
    public ResponseEntity<AnalysisSummaryDTO> reanalyze(@PathVariable UUID analysisId, Authentication authentication) {
        User user = userService.getUserByEmail(authentication.getName());
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(verificationService.reanalyze(user.getUserId(), analysisId));
    }

    /* ---------- Existing endpoints ---------- */

    @PostMapping("/evidence/{evidenceId}/analyses")
    public Analysis requestAnalysis(@PathVariable UUID evidenceId,
                                    @RequestParam UUID requestedById,
                                    @RequestParam AnalysisType analysisType) {
        return analysisService.requestAnalysis(evidenceId, requestedById, analysisType);
    }

    @GetMapping("/evidence/{evidenceId}/analyses")
    public List<Analysis> getEvidenceHistory(@PathVariable UUID evidenceId) {
        return analysisService.getEvidenceHistory(evidenceId);
    }

    @PostMapping("/analyses/{analysisId}/complete")
    public Analysis completeAnalysis(@PathVariable UUID analysisId,
                                     @RequestBody AnalysisResultInput result) {
        return analysisService.completeAnalysis(analysisId, result);
    }

    @PostMapping("/analyses/{analysisId}/fail")
    public Analysis failAnalysis(@PathVariable UUID analysisId) {
        return analysisService.failAnalysis(analysisId);
    }
}
