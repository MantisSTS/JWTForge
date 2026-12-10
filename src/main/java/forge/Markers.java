package forge;

import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Values from a token's claims that identify its owner in a response body.
 *
 * <p>This is the signal that turns a shadow replay from a guess into something worth
 * reporting: if the response to the attacker's token still carries the subject's user id,
 * email or tenant, the server handed over data belonging to someone else. Comparing
 * statuses and body sizes cannot tell that apart from two users seeing the same template.
 */
final class Markers {

    /** Claims whose values name a principal, a tenant or an account. */
    private static final List<String> NAMING_CLAIMS = Arrays.asList(
            "sub", "email", "mail", "preferred_username", "username", "user_name", "user_id",
            "userid", "uid", "upn", "unique_name", "oid", "name", "given_name", "family_name",
            "nickname", "account", "account_id", "customer_id", "tenant", "tenant_id", "tid",
            "org", "org_id", "organisation_id", "organization_id", "employee_id", "member_id",
            "profile_id", "person_id", "login", "phone_number");

    /** Values too common to prove anything if they turn up in a page. */
    private static final Set<String> TOO_COMMON = new LinkedHashSet<>(Arrays.asList(
            "user", "users", "admin", "administrator", "guest", "test", "true", "false", "null",
            "none", "anonymous", "default", "system", "root", "owner", "member", "customer",
            "support", "service", "account", "unknown", "email", "name", "staff"));

    private Markers() {
    }

    /**
     * Candidate identifying values for one credential.
     *
     * <p>A JWT supplies its own from its claims. An opaque session cookie has none to
     * give, so it uses the values the operator typed in against that session: without
     * them, leak detection for a cookie session can only ever compare similarity.
     */
    static Set<String> of(Credential credential) {
        if (credential instanceof Jwt jwt) {
            return of(jwt);
        }
        if (credential instanceof SessionCookie cookie) {
            Set<String> out = new LinkedHashSet<>();
            for (String value : cookie.markers()) {
                if (usable(value)) {
                    out.add(value);
                }
                int at = value.indexOf('@');
                if (at > 0 && usable(value.substring(0, at))) {
                    out.add(value.substring(0, at));
                }
            }
            return out;
        }
        return new LinkedHashSet<>();
    }

    /**
     * The values that identify {@code subject} and nobody else in the comparison, so a
     * shared issuer, tenant or role name never counts as a leak.
     */
    static Set<String> distinctive(Credential subject, Credential other) {
        Set<String> mine = of(subject);
        mine.removeAll(of(other));
        return mine;
    }

    /** Candidate identifying values for one token. */
    static Set<String> of(Jwt jwt) {
        Set<String> out = new LinkedHashSet<>();
        if (jwt == null) {
            return out;
        }
        for (String claim : NAMING_CLAIMS) {
            Object value = jwt.claims.get(claim);
            if (value == null) {
                continue;
            }
            String text = Json.canonical(value).trim();
            if (usable(text)) {
                out.add(text);
            }
            // An email also identifies its owner by local part alone, which is what a
            // page is more likely to render.
            int at = text.indexOf('@');
            if (at > 0) {
                String local = text.substring(0, at);
                if (usable(local)) {
                    out.add(local);
                }
            }
        }
        return out;
    }

    /** Markers present in a response body, matched without regard to case. */
    static Set<String> foundIn(String body, Set<String> markers) {
        Set<String> hits = new LinkedHashSet<>();
        if (body == null || body.isEmpty() || markers.isEmpty()) {
            return hits;
        }
        String haystack = body.toLowerCase();
        for (String marker : markers) {
            if (haystack.contains(marker.toLowerCase())) {
                hits.add(marker);
            }
        }
        return hits;
    }

    private static boolean usable(String text) {
        if (text.length() < 4 || text.length() > 256) {
            return false;
        }
        if (TOO_COMMON.contains(text.toLowerCase())) {
            return false;
        }
        // A short number matches far too much page furniture to mean anything.
        if (text.chars().allMatch(Character::isDigit) && text.length() < 5) {
            return false;
        }
        return true;
    }
}
