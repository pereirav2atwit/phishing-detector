package app;

import java.net.URL;
import java.util.ArrayList;
import java.util.List;

public class PhishingUrlAnalyzer {

    // Common words that attackers put in URLs
    private static final String[] SUSPICIOUS_KEYWORDS = {
            "login", "verify", "secure", "update", "reset",
            "billing", "account", "confirm", "password", "bank"
    };

    // Popular domains often targeted
    private static final String[] BRAND_KEYWORDS = {
            "paypal", "apple", "microsoft", "google", "amazon", "bankofamerica"
    };

    // Main method for URL risk scoring
    public UrlReport analyze(String inputUrl) {

        String original = inputUrl.trim();
        String normalized = normalizeUrl(original);

        String host = null;
        String path = null;

        double score = 0.0;                
        List<String> reasons = new ArrayList<>();

        // Parse URL using URI → URL approach
        try {
            java.net.URI uri = java.net.URI.create(normalized);
            URL parsed = uri.toURL();
            host = parsed.getHost();
            path = parsed.getPath();
        } catch (Exception e) {
            score += 2.0;
            reasons.add("Malformed or unparseable URL structure.");
        }

        // Check HTTP vs HTTPS
        if (normalized.startsWith("http://")) {
            score += 1.5;
            reasons.add("Uses HTTP instead of HTTPS.");
        }

        // URL length checks (long URLs often hide malicious strings)
        int length = normalized.length();
        if (length > 120) {
            score += 2.0;
            reasons.add("Very long URL (>120 chars).");
        } else if (length > 80) {
            score += 1.0;
            reasons.add("Long URL (>80 chars).");
        }

        // "@" symbol may hide real destinations
        if (normalized.contains("@")) {
            score += 2.0;
            reasons.add("Contains '@' which may mask true destination.");
        }

        // Encoded characters (%xx) may hide malicious payloads
        int encodedCount = countOccurrences(normalized, "%");
        if (encodedCount > 3) {
            score += 2.0;
            reasons.add("Heavy URL encoding detected.");
        } else if (encodedCount > 0) {
            score += 1.0;
            reasons.add("Contains URL-encoded characters.");
        }

        // Checks for common phishing terms
        int keywordHits = keywordMatches(normalized.toLowerCase(), SUSPICIOUS_KEYWORDS);
        if (keywordHits > 0) {
            score += Math.min(keywordHits, 3); // cap at +3
            reasons.add("Contains phishing-related keywords.");
        }

        // Analyzes host
        if (host != null) {
            String lowerHost = host.toLowerCase();

            if (lowerHost.length() > 50) {
                score += 2.0;
                reasons.add("Very long domain name.");
            } else if (lowerHost.length() > 30) {
                score += 1.0;
                reasons.add("Long domain name.");
            }

            String[] parts = lowerHost.split("\\.");
            if (parts.length > 3) {
                score += 1.5;
                reasons.add("Many subdomains may attempt impersonation.");
            }

            // Checks for hyphens (common in fake domains)
            if (hasHyphenInMainDomain(parts)) {
                score += 1.0;
                reasons.add("Hyphen in main domain.");
            }

            // Check for IP addresses instead of domain
            if (isIpAddress(lowerHost)) {
                score += 2.0;
                reasons.add("Uses raw IP address.");
            }

            // Detects typosquatting
            if (looksLikeBrandTyposquat(lowerHost)) {
                score += 3.0;
                reasons.add("Domain resembles major brand (typosquatting).");
            }
        }

        // Final score 
        score = Math.min(10, Math.max(0, score));

        // Convert numeric score to word score
        String riskLevel = classifyRisk(score);

        return new UrlReport(original, normalized, host, path, score, riskLevel, reasons);
    }


    // Helper methods

    // Adds http:// if no protocol provided
    private String normalizeUrl(String url) {
        if (!url.startsWith("http://") && !url.startsWith("https://")) {
            return "http://" + url;
        }
        return url;
    }

    // Count % encoded characters
    private int countOccurrences(String text, String sub) {
        int count = 0, idx = 0;
        while ((idx = text.indexOf(sub, idx)) != -1) {
            idx += sub.length();
            count++;
        }
        return count;
    }

    // Count phishing keywords
    private int keywordMatches(String text, String[] keywords) {
        int hits = 0;
        for (String key : keywords) if (text.contains(key)) hits++;
        return hits;
    }

    // Check if main domain contains hyphens
    private boolean hasHyphenInMainDomain(String[] parts) {
        if (parts.length < 2) return false;
        return parts[parts.length - 2].contains("-");
    }

    // Check if hostname is an IP address
    private boolean isIpAddress(String host) {
        String[] parts = host.split("\\.");
        if (parts.length != 4) return false;
        try {
            for (String p : parts) {
                int v = Integer.parseInt(p);
                if (v < 0 || v > 255) return false;
            }
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    // typosquatting detection
    private boolean looksLikeBrandTyposquat(String host) {
        String normalized = host
                .replace('0', 'o')
                .replace('1', 'l')
                .replace('3', 'e')
                .replace('5', 's');

        for (String brand : BRAND_KEYWORDS) {
            if (!host.contains(brand) && normalized.contains(brand)) return true;
        }
        return false;
    }

    // Convert score to low, medium, or high
    private String classifyRisk(double score) {
        if (score < 3) return "LOW";
        if (score < 7) return "MEDIUM";
        return "HIGH";
    }
}
