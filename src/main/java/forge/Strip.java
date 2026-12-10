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
     * Removes the Authorization header and any cookie whose value is a JWT.
     * Returns null when a token still remains somewhere in the request, since the probe
     * would then be meaningless.
     */
    static HttpRequest credentials(HttpRequest request) {
        HttpRequest out = request;
        if (out.hasHeader("Authorization")) {
            out = out.withRemovedHeader("Authorization");
        }
        String cookies = out.headerValue("Cookie");
        if (cookies != null && !cookies.isBlank()) {
            List<String> kept = new ArrayList<>();
            for (String part : cookies.split(";")) {
                String trimmed = part.trim();
                if (trimmed.isEmpty()) {
                    continue;
                }
                int eq = trimmed.indexOf('=');
                String value = eq > 0 ? trimmed.substring(eq + 1) : trimmed;
                if (Jwt.parse(value) == null) {
                    kept.add(trimmed);
                }
            }
            out = kept.isEmpty()
                    ? out.withRemovedHeader("Cookie")
                    : out.withUpdatedHeader("Cookie", String.join("; ", kept));
        }
        return Jwt.scan(Rewriter.harvestable(out)).isEmpty() ? out : null;
    }
}
