package com.tracevault.backend.controller;

import java.util.List;
import java.util.Map;
import java.util.UUID;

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

import com.tracevault.backend.dto.AnalysisSummaryDTO;
import com.tracevault.backend.entity.Analysis;
import com.tracevault.backend.entity.User;
import com.tracevault.backend.enms.AnalysisType;
import com.tracevault.backend.service.AnalysisService;
import com.tracevault.backend.service.AnalysisService.AnalysisResultInput;
import com.tracevault.backend.service.UserService;
import com.tracevault.backend.service.VerificationService;

@RestController
@RequestMapping("/api")
public class AnalysisController {
    private final AnalysisService analysisService;
    private final VerificationService verificationService;
    private final UserService userService;

    public AnalysisController(AnalysisService analysisService,
                              VerificationService verificationService,
                              UserService userService) {
        this.analysisService = analysisService;
        this.verificationService = verificationService;
        this.userService = userService;
    }

    /* ---------- Used by the frontend (dashboard, upload, history, report) ---------- */

    /** Upload a file: stores it, computes its SHA-256 hash and starts an analysis. */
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
