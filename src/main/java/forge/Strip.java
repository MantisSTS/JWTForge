package forge;

import burp.api.montoya.http.message.requests.HttpRequest;

import java.util.ArrayList;
import java.util.List;

/**
 * Builds the unauthenticated version of a request, used as a third sample.
 *
 * <p>Without it, an endpoint that was never protected in the first place looks exactly
 * like a broken authorisation check: both roles get the same answer because everyone
 * does. Knowing that changes what gets reported.
 */
final class Strip {

    private Strip() {
    }

    /**
     * Removes the Authorization header, any cookie whose value is a JWT, and any cookie
     * being tracked as a session. Returns null when a credential still remains somewhere
     * in the request, since the probe would then be meaningless.
     */
    static HttpRequest credentials(HttpRequest request, CookieTracker cookies) {
        HttpRequest out = request;
        if (out.hasHeader("Authorization")) {
            out = out.withRemovedHeader("Authorization");
        }
        String header = out.headerValue("Cookie");
        if (header != null && !header.isBlank()) {
            List<String> kept = new ArrayList<>();
            for (String part : header.split(";")) {
                String trimmed = part.trim();
                if (trimmed.isEmpty()) {
                    continue;
                }
                int eq = trimmed.indexOf('=');
                String name = eq > 0 ? trimmed.substring(0, eq) : trimmed;
                String value = eq > 0 ? trimmed.substring(eq + 1) : trimmed;
                boolean tracked = cookies != null && cookies.trackedNames().contains(name);
                if (Jwt.parse(value) == null && !tracked) {
                    kept.add(trimmed);
                }
            }
            out = kept.isEmpty()
                    ? out.withRemovedHeader("Cookie")
                    : out.withUpdatedHeader("Cookie", String.join("; ", kept));
        }
        boolean tokenLeft = !Jwt.scan(Rewriter.harvestable(out)).isEmpty();
        boolean cookieLeft = cookies != null && !cookies.inRequest(out).isEmpty();
        return tokenLeft || cookieLeft ? null : out;
    }
}
