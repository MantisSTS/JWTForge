package forge;

import burp.api.montoya.http.message.requests.HttpRequest;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * Builds the credential substitutions used by the keeper and the replayer.
 *
 * <p>Both kinds are handled in one pass: JWTs are found by scanning the request, tracked
 * session cookies by asking the tracker which of them the request is carrying.
 */
final class Freshen {

    private Freshen() {
    }

    /**
     * Brings every token in a request up to the newest issue of its own identity.
     * Used before replaying a stored request, so a keepalive never goes out with the
     * stale token it was captured with.
     */
    static HttpRequest refreshed(HttpRequest request, TokenStore store,
            CookieTracker cookies, Set<String> volatileClaims) {
        Map<String, String> swaps = new LinkedHashMap<>();
        for (String raw : Jwt.scan(Rewriter.harvestable(request))) {
            Jwt jwt = Jwt.parse(raw);
            if (jwt == null) {
                continue;
            }
            Credential fresher = store.fresherThan(jwt.identity(volatileClaims), jwt);
            if (fresher != null) {
                swaps.put(raw, fresher.raw());
            }
        }
        if (cookies != null) {
            swaps.putAll(cookies.swaps(request, null));
        }
        return Rewriter.apply(request, swaps).request;
    }

    /**
     * Rewrites a request so it is sent as the given identity: every token belonging to
     * someone else is replaced with that identity's freshest token.
     */
    static HttpRequest sentAs(HttpRequest request, TokenStore.Entry target,
            CookieTracker cookies, Set<String> volatileClaims) {
        Credential replacement = target.credential;
        if (replacement == null) {
            return request;
        }
        Map<String, String> swaps = new LinkedHashMap<>();
        if (replacement instanceof Jwt) {
            for (String raw : Jwt.scan(Rewriter.harvestable(request))) {
                Jwt jwt = Jwt.parse(raw);
                if (jwt == null || raw.equals(replacement.raw())) {
                    continue;
                }
                if (!jwt.identity(volatileClaims).equals(target.identity)) {
                    swaps.put(raw, replacement.raw());
                }
            }
        } else if (cookies != null) {
            swaps.putAll(cookies.swaps(request, target.identity));
        }
        return Rewriter.apply(request, swaps).request;
    }

    /** True when the request carries a token that is not already the target's. */
    static boolean wouldChange(HttpRequest request, String targetIdentity,
            CookieTracker cookies, Set<String> volatileClaims) {
        for (String raw : Jwt.scan(Rewriter.harvestable(request))) {
            Jwt jwt = Jwt.parse(raw);
            if (jwt != null && !jwt.identity(volatileClaims).equals(targetIdentity)) {
                return true;
            }
        }
        return cookies != null && cookies.wouldChange(request, targetIdentity);
    }
}
