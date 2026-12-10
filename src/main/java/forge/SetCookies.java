package forge;

import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Reads {@code Set-Cookie} response headers.
 *
 * <p>Burp's cookie jar only watches the tools you tick in its settings, and extension
 * traffic sent through {@code api.http().sendRequest} is never one of them. So when a
 * keepalive call rotates an httpOnly refresh cookie, the new value lands nowhere: the
 * next keepalive replays the spent one and the session dies. Parsing the header here
 * lets the keeper put the new value into the jar itself.
 */
final class SetCookies {

    /** Formats seen in the wild for {@code Expires}, loosest last. */
    private static final DateTimeFormatter[] DATES = {
        DateTimeFormatter.RFC_1123_DATE_TIME,
        DateTimeFormatter.ofPattern("EEE, dd-MMM-yyyy HH:mm:ss zzz", Locale.ENGLISH),
        DateTimeFormatter.ofPattern("EEE, dd MMM yyyy HH:mm:ss zzz", Locale.ENGLISH),
        DateTimeFormatter.ofPattern("EEE MMM d HH:mm:ss yyyy", Locale.ENGLISH),
    };

    static final class Parsed {
        final String name;
        final String value;
        final String path;
        final String domain;
        /** Null when the cookie is for the session only. */
        final ZonedDateTime expires;

        Parsed(String name, String value, String path, String domain, ZonedDateTime expires) {
            this.name = name;
            this.value = value;
            this.path = path;
            this.domain = domain;
            this.expires = expires;
        }

        @Override
        public String toString() {
            return name + "=" + Jwt.trim(value, 12) + " path=" + path + " domain=" + domain;
        }
    }

    private SetCookies() {
    }

    /**
     * Parses one {@code Set-Cookie} value. Returns null when there is no name=value pair
     * to take. {@code host} and {@code requestPath} supply the defaults the RFC gives a
     * cookie that names no Domain or Path of its own.
     */
    static Parsed parse(String header, String host, String requestPath) {
        if (header == null || header.isBlank()) {
            return null;
        }
        String[] parts = header.split(";");
        String pair = parts[0].trim();
        int eq = pair.indexOf('=');
        if (eq <= 0) {
            return null;
        }
        String name = pair.substring(0, eq).trim();
        String value = pair.substring(eq + 1).trim();
        if (name.isEmpty()) {
            return null;
        }

        String path = null;
        String domain = null;
        ZonedDateTime expires = null;
        Long maxAge = null;

        for (int i = 1; i < parts.length; i++) {
            String attr = parts[i].trim();
            int sep = attr.indexOf('=');
            String key = (sep < 0 ? attr : attr.substring(0, sep)).trim().toLowerCase(Locale.ROOT);
            String val = sep < 0 ? "" : attr.substring(sep + 1).trim();
            switch (key) {
                case "path" -> path = val;
                case "domain" -> domain = val.startsWith(".") ? val.substring(1) : val;
                case "expires" -> expires = date(val);
                case "max-age" -> maxAge = number(val);
                default -> { /* httponly, secure, samesite, partitioned: nothing to keep */ }
            }
        }
        // RFC 6265: Max-Age wins over Expires when both are present.
        if (maxAge != null) {
            expires = ZonedDateTime.now(ZoneOffset.UTC).plusSeconds(maxAge);
        }
        if (path == null || path.isBlank()) {
            path = defaultPath(requestPath);
        }
        if (domain == null || domain.isBlank()) {
            domain = host;
        }
        return new Parsed(name, value, path, domain, expires);
    }

    /** Every parsable cookie in a response's headers. */
    static List<Parsed> all(List<String> headers, String host, String requestPath) {
        List<Parsed> out = new ArrayList<>();
        if (headers == null) {
            return out;
        }
        for (String h : headers) {
            Parsed p = parse(h, host, requestPath);
            if (p != null) {
                out.add(p);
            }
        }
        return out;
    }

    /** The default-path algorithm of RFC 6265 section 5.1.4. */
    static String defaultPath(String requestPath) {
        if (requestPath == null || !requestPath.startsWith("/")) {
            return "/";
        }
        int lastSlash = requestPath.lastIndexOf('/');
        return lastSlash <= 0 ? "/" : requestPath.substring(0, lastSlash);
    }

    private static ZonedDateTime date(String text) {
        for (DateTimeFormatter f : DATES) {
            try {
                return ZonedDateTime.parse(text, f);
            } catch (RuntimeException ignored) {
                // try the next shape
            }
        }
        return null;
    }

    private static Long number(String text) {
        try {
            return Long.parseLong(text.trim());
        } catch (RuntimeException e) {
            return null;
        }
    }
}
