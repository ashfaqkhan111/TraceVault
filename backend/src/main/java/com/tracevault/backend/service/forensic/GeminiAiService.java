package com.tracevault.backend.service.forensic;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import com.tracevault.backend.enms.AnalysisModule;
import com.tracevault.backend.enms.FindingSeverity;
import com.tracevault.backend.enms.RiskLabel;
import com.tracevault.backend.service.forensic.ForensicModels.DetectedFinding;
import com.tracevault.backend.service.forensic.ForensicModels.EmailAnalysisResult;
import com.tracevault.backend.service.forensic.ForensicModels.ExtractedMetadata;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * Generates grounded AI forensic summaries and timeline groupings using Google Gemini,
 * with a deterministic evidence-grounded fallback when no API key is configured or
 * the external API is unreachable.
 */
@Service
public class GeminiAiService {

    private static final Logger log = LoggerFactory.getLogger(GeminiAiService.class);

    private final String apiKey;
    private final String model;
    private final String endpointBase;
    private final ObjectMapper objectMapper;
    private final HttpClient httpClient;

    public GeminiAiService(
            @Value("${tracevault.ai.gemini.api-key:${GEMINI_API_KEY:}}") String apiKey,
            @Value("${tracevault.ai.gemini.model:gemini-2.5-flash}") String model,
            @Value("${tracevault.ai.gemini.endpoint:https://generativelanguage.googleapis.com/v1beta/models}") String endpointBase,
            ObjectMapper objectMapper) {
        this.apiKey = apiKey == null ? "" : apiKey.trim();
        this.model = model;
        this.endpointBase = endpointBase;
        this.objectMapper = objectMapper;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(8))
                .build();
    }

    public record AiGenerationResult(
            String summaryText,
            List<String> keyRisks,
            int confidencePct,
            String flowId,
            Map<String, String> timelineGroups,
            List<String> extraLimitations) {}

    public AiGenerationResult generate(
            String fileName,
            String formatVersion,
            long fileSizeBytes,
            boolean hashVerified,
            int riskScore,
            RiskLabel riskLabel,
            int checksCount,
            Map<AnalysisModule, Integer> moduleScores,
            List<DetectedFinding> findings,
            List<ExtractedMetadata> metadata,
            EmailAnalysisResult emailResult) {

        if (!apiKey.isBlank()) {
            try {
                AiGenerationResult gemini = callGemini(
                        fileName, formatVersion, fileSizeBytes, hashVerified, riskScore, riskLabel,
                        checksCount, moduleScores, findings, metadata, emailResult);
                if (gemini != null) {
                    return gemini;
                }
            } catch (Exception e) {
                log.warn("Gemini AI summary call failed, using grounded deterministic fallback: {}", e.getMessage());
            }
        }

        return buildDeterministicFallback(
                fileName, formatVersion, hashVerified, riskScore, riskLabel,
                checksCount, findings, metadata, emailResult);
    }

    private AiGenerationResult callGemini(
            String fileName,
            String formatVersion,
            long fileSizeBytes,
            boolean hashVerified,
            int riskScore,
            RiskLabel riskLabel,
            int checksCount,
            Map<AnalysisModule, Integer> moduleScores,
            List<DetectedFinding> findings,
            List<ExtractedMetadata> metadata,
            EmailAnalysisResult emailResult) throws Exception {

        String prompt = buildPrompt(
                fileName, formatVersion, fileSizeBytes, hashVerified, riskScore, riskLabel,
                checksCount, moduleScores, findings, metadata, emailResult);

        Map<String, Object> body = Map.of(
                "contents", List.of(Map.of(
                        "parts", List.of(Map.of("text", prompt)))),
                "generationConfig", Map.of(
                        "temperature", 0.2,
                        "responseMimeType", "application/json"));

        String url = endpointBase + "/" + model + ":generateContent?key=" + apiKey;
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(url))
                .header("Content-Type", "application/json")
                .timeout(Duration.ofSeconds(18))
                .POST(HttpRequest.BodyPublishers.ofString(objectMapper.writeValueAsString(body)))
                .build();

        HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            log.warn("Gemini API returned HTTP {}", resp.statusCode());
            return null;
        }

        JsonNode root = objectMapper.readTree(resp.body());
        JsonNode textNode = root.path("candidates").path(0).path("content").path("parts").path(0).path("text");
        if (textNode.isMissingNode() || textNode.asText().isBlank()) {
            return null;
        }

        String rawJson = stripCodeFences(textNode.asText());
        JsonNode parsed = objectMapper.readTree(rawJson);

        String summaryText = parsed.path("summaryText").asText("").trim();
        if (summaryText.isBlank()) {
            return null;
        }

        List<String> keyRisks = new ArrayList<>();
        if (parsed.path("keyRisks").isArray()) {
            for (JsonNode n : parsed.path("keyRisks")) {
                String v = n.asText("").trim();
                if (!v.isBlank() && keyRisks.size() < 5) {
                    keyRisks.add(v);
                }
            }
        }
        if (keyRisks.isEmpty()) {
            keyRisks.add(findings.isEmpty() ? "No suspicious signals detected" : findings.get(0).title());
        }

        int confidence = parsed.path("confidencePct").asInt(computeBaseConfidence(checksCount, findings.size()));
        confidence = Math.max(50, Math.min(98, confidence));

        Map<String, String> groups = defaultTimelineGroups();
        JsonNode tg = parsed.path("timelineGroups");
        if (tg.isObject()) {
            for (String key : List.of("UPLOAD", "HASH", "METADATA", "TRIAGE", "REPORT")) {
                String val = tg.path(key).asText("").trim();
                if (!val.isBlank()) {
                    groups.put(key, val);
                }
            }
        }

        List<String> extraLimitations = new ArrayList<>();
        if (parsed.path("limitations").isArray()) {
            for (JsonNode n : parsed.path("limitations")) {
                String v = n.asText("").trim();
                if (!v.isBlank() && extraLimitations.size() < 2) {
                    extraLimitations.add(v);
                }
            }
        }

        return new AiGenerationResult(
                summaryText,
                keyRisks,
                confidence,
                "gemini:" + model,
                groups,
                extraLimitations);
    }

    private String buildPrompt(
            String fileName,
            String formatVersion,
            long fileSizeBytes,
            boolean hashVerified,
            int riskScore,
            RiskLabel riskLabel,
            int checksCount,
            Map<AnalysisModule, Integer> moduleScores,
            List<DetectedFinding> findings,
            List<ExtractedMetadata> metadata,
            EmailAnalysisResult emailResult) throws Exception {

        Map<String, Object> facts = new LinkedHashMap<>();
        facts.put("fileName", fileName);
        facts.put("formatVersion", formatVersion);
        facts.put("fileSizeBytes", fileSizeBytes);
        facts.put("hashVerified", hashVerified);
        facts.put("riskScore", riskScore);
        facts.put("riskLabel", riskLabel.name());
        facts.put("checksCount", checksCount);
        facts.put("moduleScores", moduleScores);
        facts.put("findings", findings.stream().map(f -> Map.of(
                "severity", f.severity().name(),
                "module", f.module().name(),
                "title", f.title(),
                "description", f.description(),
                "evidenceRef", f.evidenceRef())).toList());
        facts.put("anomalousMetadata", metadata.stream()
                .filter(ExtractedMetadata::anomaly)
                .map(m -> Map.of("key", m.key(), "value", m.value()))
                .toList());
        if (emailResult != null) {
            facts.put("emailSummary", Map.of(
                    "from", emailResult.fromAddress() == null ? "unknown" : emailResult.fromAddress(),
                    "replyTo", emailResult.replyTo() == null ? "none" : emailResult.replyTo(),
                    "spf", emailResult.spfResult().name(),
                    "dkim", emailResult.dkimResult().name(),
                    "dmarc", emailResult.dmarcResult().name(),
                    "linksCount", emailResult.links().size()));
        }

        return """
                You are TraceVault AI, a cautious digital forensics assistant.
                Summarize ONLY the recorded forensic facts below without inventing claims.
                Distinguish observable evidence from heuristic risk indicators and never declare absolute proof of guilt or safety.

                Recorded forensic facts (JSON):
                """ + objectMapper.writeValueAsString(facts) + """

                Respond with strict JSON matching this schema:
                {
                  "summaryText": "2-4 clear sentences summarizing the evidence integrity, key findings, risk posture, and recommended investigator next step.",
                  "keyRisks": ["2 to 4 concise 2-5 word risk badges grounded in the findings"],
                  "confidencePct": 85,
                  "timelineGroups": {
                    "UPLOAD": "Collection & Intake",
                    "HASH": "Integrity Sealing",
                    "METADATA": "Structural & Metadata Inspection",
                    "TRIAGE": "Threat & Indicator Triage",
                    "REPORT": "AI Synthesis & Reporting"
                  },
                  "limitations": ["0 or 1 artifact-specific forensic limitation"]
                }
                """;
    }

    private AiGenerationResult buildDeterministicFallback(
            String fileName,
            String formatVersion,
            boolean hashVerified,
            int riskScore,
            RiskLabel riskLabel,
            int checksCount,
            List<DetectedFinding> findings,
            List<ExtractedMetadata> metadata,
            EmailAnalysisResult emailResult) {

        long highCount = findings.stream().filter(f -> f.severity() == FindingSeverity.HIGH).count();
        long medCount = findings.stream().filter(f -> f.severity() == FindingSeverity.MEDIUM).count();
        long lowCount = findings.stream().filter(f -> f.severity() == FindingSeverity.LOW).count();
        long anomalies = metadata.stream().filter(ExtractedMetadata::anomaly).count();

        StringBuilder sb = new StringBuilder();
        sb.append("Automated forensic analysis of ").append(fileName)
                .append(" (").append(formatVersion).append(") completed across ")
                .append(checksCount).append(" checks with an overall risk score of ")
                .append(riskScore).append("/100 (")
                .append(riskLabel.name().replace('_', '-').toLowerCase(Locale.ROOT)).append(" risk). ");

        if (hashVerified) {
            sb.append("The SHA-256 digest matches the stored original, confirming post-upload evidence integrity. ");
        } else {
            sb.append("WARNING: The SHA-256 digest did not match the stored original—verify chain of custody immediately. ");
        }

        if (findings.isEmpty()) {
            sb.append("No suspicious indicators or metadata anomalies were flagged by static inspection; standard investigator review is still advised before relying on the artifact.");
        } else {
            sb.append("Inspection recorded ").append(findings.size()).append(" finding(s) (")
                    .append(highCount).append(" high, ").append(medCount).append(" medium, ").append(lowCount)
                    .append(" low) and ").append(anomalies).append(" anomalous metadata field(s)");
            if (emailResult != null) {
                sb.append(", with email authentication results SPF=")
                        .append(emailResult.spfResult().name())
                        .append(", DKIM=").append(emailResult.dkimResult().name())
                        .append(", DMARC=").append(emailResult.dmarcResult().name());
            }
            sb.append(". Primary indicator: ").append(findings.get(0).title())
                    .append(". Manual examiner verification of flagged items is recommended.");
        }

        List<String> keyRisks = new ArrayList<>();
        for (DetectedFinding f : findings) {
            if (keyRisks.size() < 4) {
                keyRisks.add(shortenBadge(f.title()));
            }
        }
        if (keyRisks.isEmpty()) {
            keyRisks.add("Hash verified intact");
            keyRisks.add("No suspicious indicators");
        }

        List<String> extraLimitations = new ArrayList<>();
        if (emailResult != null) {
            extraLimitations.add("Email link verdicts rely on static URL and header heuristics without live detonation or external threat-intel lookups.");
        }

        return new AiGenerationResult(
                sb.toString(),
                keyRisks,
                computeBaseConfidence(checksCount, findings.size()),
                "deterministic-forensic-v1",
                defaultTimelineGroups(),
                extraLimitations);
    }

    private int computeBaseConfidence(int checksCount, int findingsCount) {
        int base = 76 + Math.min(16, checksCount * 2) + (findingsCount > 0 ? 3 : 0);
        return Math.max(70, Math.min(95, base));
    }

    private Map<String, String> defaultTimelineGroups() {
        Map<String, String> map = new LinkedHashMap<>();
        map.put("UPLOAD", "Collection & Intake");
        map.put("HASH", "Integrity Sealing");
        map.put("METADATA", "Metadata & Structural Inspection");
        map.put("TRIAGE", "Threat & Malware Triage");
        map.put("REPORT", "AI Synthesis & Reporting");
        return map;
    }

    private String shortenBadge(String title) {
        if (title.length() <= 36) return title;
        return title.substring(0, 33).trim() + "...";
    }

    private String stripCodeFences(String raw) {
        String s = raw.trim();
        if (s.startsWith("```")) {
            int firstNewline = s.indexOf('\n');
            if (firstNewline > 0) s = s.substring(firstNewline + 1);
            if (s.endsWith("```")) s = s.substring(0, s.length() - 3);
        }
        return s.trim();
    }
}
