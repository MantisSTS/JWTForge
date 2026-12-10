package forge;

import burp.api.montoya.http.message.Cookie;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Brings a stored request's Cookie header up to date from Burp's cookie jar.
 *
 * <p>Access tokens are only half the problem: the refresh call that mints them usually
 * authenticates with an httpOnly refresh cookie, and plenty of identity providers rotate
 * that cookie on every use. Replaying the captured request verbatim would then send a
 * spent refresh token, so the current value is read from the jar instead.
 */
final class Cookies {

    private Cookies() {
    }

    static HttpRequest refreshed(HttpRequest request, List<Cookie> jar) {
        String header = request.headerValue("Cookie");
        if (header == null || header.isBlank() || jar == null || jar.isEmpty()) {
            return request;
        }
        String host = host(request);

        Map<String, String> current = new LinkedHashMap<>();
        for (Cookie cookie : jar) {
            if (domainMatches(host, cookie.domain())) {
                current.put(cookie.name(), cookie.value());
            }
        }
        String merged = mergeHeader(header, current);
        return merged == null ? request : request.withUpdatedHeader("Cookie", merged);
    }

    /**
     * Rewrites a Cookie header with the newest value for each name, keeping the original
     * order and anything it cannot parse. Returns null when nothing needed changing.
     */
    static String mergeHeader(String header, Map<String, String> current) {
        if (header == null || current == null || current.isEmpty()) {
            return null;
        }
        List<String> parts = new ArrayList<>();
        boolean changed = false;
        for (String part : header.split(";")) {
            String trimmed = part.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            int eq = trimmed.indexOf('=');
            if (eq <= 0) {
                parts.add(trimmed);
                continue;
            }
            String name = trimmed.substring(0, eq);
            String value = trimmed.substring(eq + 1);
            String latest = current.get(name);
            if (latest != null && !latest.equals(value)) {
                parts.add(name + "=" + latest);
                changed = true;
            } else {
                parts.add(trimmed);
            }
        }
        return changed ? String.join("; ", parts) : null;
    }

    private static String host(HttpRequest request) {
        try {
            if (request.httpService() != null) {
                return request.httpService().host();
            }
        } catch (RuntimeException ignored) {
            // fall through to the header
        }
        String header = request.headerValue("Host");
        return header == null ? "" : header.split(":")[0];
    }

    /** Cookie-jar domains may be stored with a leading dot and cover subdomains. */
    static boolean domainMatches(String host, String domain) {
        if (host == null || host.isEmpty() || domain == null || domain.isEmpty()) {
            return false;
        }
        String d = domain.startsWith(".") ? domain.substring(1) : domain;
        return host.equalsIgnoreCase(d) || host.toLowerCase().endsWith("." + d.toLowerCase());
    }
}
