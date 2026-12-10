package forge;

import burp.api.montoya.http.message.requests.HttpRequest;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/** Builds the token substitutions used by the keeper and the replayer. */
final class Freshen {

    private Freshen() {
    }

    /**
     * Brings every token in a request up to the newest issue of its own identity.
     * Used before replaying a stored request, so a keepalive never goes out with the
     * stale token it was captured with.
     */
    static HttpRequest refreshed(HttpRequest request, TokenStore store, Set<String> volatileClaims) {
        Map<String, String> swaps = new LinkedHashMap<>();
        for (String raw : Jwt.scan(Rewriter.harvestable(request))) {
            Jwt jwt = Jwt.parse(raw);
            if (jwt == null) {
                continue;
            }
            Jwt fresher = store.fresherThan(jwt.identity(volatileClaims), jwt);
            if (fresher != null) {
                swaps.put(raw, fresher.raw);
            }
        }
        return Rewriter.apply(request, swaps).request;
    }

    /**
     * Rewrites a request so it is sent as the given identity: every token belonging to
     * someone else is replaced with that identity's freshest token.
     */
    static HttpRequest sentAs(HttpRequest request, TokenStore.Entry target, Set<String> volatileClaims) {
        Jwt replacement = target.jwt;
        if (replacement == null) {
            return request;
        }
        Map<String, String> swaps = new LinkedHashMap<>();
        for (String raw : Jwt.scan(Rewriter.harvestable(request))) {
            Jwt jwt = Jwt.parse(raw);
            if (jwt == null || raw.equals(replacement.raw)) {
                continue;
            }
            if (!jwt.identity(volatileClaims).equals(target.identity)) {
                swaps.put(raw, replacement.raw);
            }
        }
        return Rewriter.apply(request, swaps).request;
    }

    /** True when the request carries a token that is not already the target's. */
    static boolean wouldChange(HttpRequest request, String targetIdentity, Set<String> volatileClaims) {
        for (String raw : Jwt.scan(Rewriter.harvestable(request))) {
            Jwt jwt = Jwt.parse(raw);
            if (jwt != null && !jwt.identity(volatileClaims).equals(targetIdentity)) {
                return true;
            }
        }
        return false;
    }
}
