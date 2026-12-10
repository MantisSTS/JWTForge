package forge;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** A JWT seen on the wire, plus the identity it represents. */
final class Jwt {

    /**
     * A JWT header always starts with '{"' once decoded, which is "eyJ" in base64url,
     * so anchoring on that keeps this from matching arbitrary dotted base64.
     */
    private static final Pattern TOKEN = Pattern.compile(
            "eyJ[A-Za-z0-9_-]{4,}\\.[A-Za-z0-9_-]{4,}\\.[A-Za-z0-9_-]*");

    final String raw;
    final Map<String, Object> header;
    final Map<String, Object> claims;
    final String alg;
    final Long iat;
    final Long exp;
    final Long nbf;
    final long firstSeenMs;

    private Jwt(String raw, Map<String, Object> header, Map<String, Object> claims) {
        this.raw = raw;
        this.header = header;
        this.claims = claims;
        Object a = header.get("alg");
        this.alg = a == null ? "?" : String.valueOf(a);
        this.iat = Json.epoch(claims, "iat");
        this.exp = Json.epoch(claims, "exp");
        this.nbf = Json.epoch(claims, "nbf");
        this.firstSeenMs = System.currentTimeMillis();
    }

    /** Decodes a candidate token, or returns null when it is not a readable JWT. */
    static Jwt parse(String raw) {
        String[] parts = raw.split("\\.", -1);
        if (parts.length < 2) {
            return null;
        }
        Map<String, Object> header = Json.object(decode(parts[0]));
        if (header == null || !header.containsKey("alg")) {
            return null;
        }
        Map<String, Object> claims = Json.object(decode(parts[1]));
        if (claims == null) {
            return null; // nested/encrypted JWT payload: nothing we can key on
        }
        return new Jwt(raw, header, claims);
    }

    /** Every distinct JWT in a blob of text, in the order first seen. */
    static Set<String> scan(String text) {
        Set<String> out = new LinkedHashSet<>();
        if (text == null) {
            return out;
        }
        Matcher m = TOKEN.matcher(text);
        while (m.find()) {
            out.add(m.group());
        }
        return out;
    }

    private static String decode(String b64url) {
        try {
            return new String(Base64.getUrlDecoder().decode(pad(b64url)), StandardCharsets.UTF_8);
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static String pad(String s) {
        int rem = s.length() % 4;
        if (rem == 0) {
            return s;
        }
        return s + "====".substring(rem);
    }

    /**
     * The fingerprint of "who this token is for". Everything in the payload except
     * the claims that change on every re-issue, plus the signing algorithm so that
     * a hand-crafted alg:none copy is never mistaken for the real thing.
     */
    String identity(Set<String> volatileClaims) {
        Map<String, Object> stable = new TreeMap<>();
        for (Map.Entry<String, Object> e : claims.entrySet()) {
            if (!volatileClaims.contains(e.getKey().toLowerCase())) {
                stable.put(e.getKey(), e.getValue());
            }
        }
        String kid = header.get("kid") == null ? "" : String.valueOf(header.get("kid"));
        return alg + "|" + kid + "|" + Json.canonical(stable);
    }

    /** A short human label for the UI, built from whichever naming claims exist. */
    String label() {
        String[] preferred = {"sub", "preferred_username", "username", "email", "user_id",
                "uid", "name", "client_id", "azp", "upn", "unique_name", "oid"};
        Map<String, String> bits = new LinkedHashMap<>();
        for (String k : preferred) {
            String v = Json.text(claims, k);
            if (v != null && !v.isEmpty()) {
                bits.put(k, v);
                if (bits.size() == 2) {
                    break;
                }
            }
        }
        if (bits.isEmpty()) {
            for (Map.Entry<String, Object> e : claims.entrySet()) {
                bits.put(e.getKey(), Json.canonical(e.getValue()));
                if (bits.size() == 2) {
                    break;
                }
            }
        }
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> e : bits.entrySet()) {
            if (sb.length() > 0) {
                sb.append("  ");
            }
            sb.append(e.getKey()).append('=').append(trim(e.getValue(), 40));
        }
        return sb.length() == 0 ? "(no claims)" : sb.toString();
    }

    /** Roles/scopes, for spotting at a glance that a token is the privileged one. */
    String roles() {
        String[] keys = {"scope", "scp", "roles", "role", "realm_access", "authorities",
                "permissions", "groups", "is_admin", "admin"};
        for (String k : keys) {
            String v = Json.text(claims, k);
            if (v != null && !v.isEmpty()) {
                return trim(v, 90);
            }
        }
        return "";
    }

    boolean isExpired(long skewSeconds) {
        return exp != null && exp * 1000L < System.currentTimeMillis() - skewSeconds * 1000L;
    }

    /** Seconds until exp, or null when the token carries no expiry. */
    Long secondsLeft() {
        return exp == null ? null : exp - System.currentTimeMillis() / 1000L;
    }

    /**
     * True when this token is a later issue of the same identity than {@code other}.
     * iat decides it when both carry one, then exp, then order of arrival.
     */
    boolean fresherThan(Jwt other) {
        if (other == null) {
            return true;
        }
        if (raw.equals(other.raw)) {
            return false;
        }
        if (iat != null && other.iat != null && !iat.equals(other.iat)) {
            return iat > other.iat;
        }
        if (exp != null && other.exp != null && !exp.equals(other.exp)) {
            return exp > other.exp;
        }
        return firstSeenMs > other.firstSeenMs;
    }

    static String trim(String s, int max) {
        if (s == null) {
            return "";
        }
        return s.length() <= max ? s : s.substring(0, max - 1) + "…";
    }

    String shortRaw() {
        if (raw.length() <= 34) {
            return raw;
        }
        return raw.substring(0, 16) + "…" + raw.substring(raw.length() - 14);
    }
}
