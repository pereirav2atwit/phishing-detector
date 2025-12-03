package app;

import java.util.ArrayList;
import java.util.List;

public class UrlReport {

    // URL entered by the user
    private final String originalUrl;

    // Normalized form (ensures protocol is present)
    private final String normalizedUrl;

    // Extracted domain/host from the URL
    private final String host;

    // Extracted path section
    private final String path;

    // Numeric risk score (0–10)
    private final double riskScore;

    // LOW / MEDIUM / HIGH label
    private final String riskLevel;

    // List of heuristics that triggered during analysis
    private final List<String> reasons;

    // Constructor to store all report fields
    public UrlReport(String originalUrl,
                     String normalizedUrl,
                     String host,
                     String path,
                     double riskScore,
                     String riskLevel,
                     List<String> reasons) {

        this.originalUrl = originalUrl;
        this.normalizedUrl = normalizedUrl;
        this.host = host;
        this.path = path;
        this.riskScore = riskScore;
        this.riskLevel = riskLevel;

        // Copy reasons into a new list so the original isn't modified externally
        this.reasons = new ArrayList<>(reasons);
    }

    // Getters for report fields
    public String getOriginalUrl() { return originalUrl; }
    public String getNormalizedUrl() { return normalizedUrl; }
    public String getHost() { return host; }
    public String getPath() { return path; }
    public double getRiskScore() { return riskScore; }
    public String getRiskLevel() { return riskLevel; }

    // Return a safe copy of the heuristic reasons
    public List<String> getReasons() { return new ArrayList<>(reasons); }

    // Convert the report into formatted text for display in the GUI
    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder();

        sb.append("=== Phishing URL Analysis Report ===\n\n");
        sb.append("Original URL:   ").append(originalUrl).append("\n");
        sb.append("Normalized URL: ").append(normalizedUrl).append("\n");
        sb.append("Host:           ").append(host == null ? "(unavailable)" : host).append("\n");
        sb.append("Path:           ").append(path == null ? "(unavailable)" : path).append("\n\n");

        sb.append("Risk Score:     ").append(String.format("%.2f", riskScore)).append(" / 10\n");
        sb.append("Risk Level:     ").append(riskLevel).append("\n\n");

        // List triggered heuristics or show "none"
        if (reasons.isEmpty()) {
            sb.append("No suspicious indicators detected.\n");
        } else {
            sb.append("Triggered Heuristics:\n");
            for (String r : reasons) {
                sb.append(" - ").append(r).append("\n");
            }
        }

        return sb.toString();
    }
}
