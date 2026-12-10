package forge;

import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;

/**
 * Follows opaque session cookies as sessions, the way identity matching follows JWTs.
 *
 * <p>A JWT says who it is for, so Forge can group tokens with no help. {@code PHPSESSID}
 * says nothing, so two rules stand in for the claims:
 *
 * <ol>
 *   <li><b>the operator binds it once.</b> Right-click a request that is logged in as the
 *       role you care about and name it. That name, with the host and the cookie name, is
 *       the identity, and it never changes however often the value does;</li>
 *   <li><b>rotation is followed by chain of custody.</b> A {@code Set-Cookie} is credited
 *       to the session whose value the request that earned it was carrying. That is what
 *       keeps two roles logged into the same host apart, and it is why a value arriving
 *       out of nowhere is reported rather than guessed at.</li>
 * </ol>
 *
 * <p>Nothing here does anything until a cookie is bound, so the feature is inert for
 * anybody who does not use it.
 */
final class CookieTracker {

    /**
     * Shorter values are not substituted. A session id is long and unmistakable; a short
     * one risks matching unrelated text elsewhere in the request, because substitution is
     * by value and not by position.
     */
    static final int MIN_VALUE_LENGTH = 8;

    private final TokenStore store;
    private final Config config;
    private final Consumer<String> log;

    /** host|name already reported as carrying a value nobody claims, to stop log spam. */
    private final Set<String> reported = java.util.concurrent.ConcurrentHashMap.newKeySet();

    CookieTracker(TokenStore store, Config config, Consumer<String> log) {
        this.store = store;
        this.config = config;
        this.log = log;
    }

    // ---------------------------------------------------------------- pure helpers

    /** Splits a Cookie header, keeping the order the client sent. */
    static Map<String, String> parse(String header) {
        Map<String, String> out = new LinkedHashMap<>();
        if (header == null || header.isBlank()) {
            return out;
        }
        for (String part : header.split(";")) {
            String trimmed = part.trim();
            int eq = trimmed.indexOf('=');
            if (eq > 0) {
                out.putIfAbsent(trimmed.substring(0, eq).trim(), trimmed.substring(eq + 1));
            }
        }
        return out;
    }

    static String hostOf(HttpRequest request) {
        if (request == null) {
            return "";
        }
        try {
            if (request.httpService() != null) {
                return request.httpService().host().toLowerCase(Locale.ROOT);
            }
        } catch (RuntimeException ignored) {
            // fall through to the header
        }
        String header = request.headerValue("Host");
        return header == null ? "" : header.split(":")[0].toLowerCase(Locale.ROOT);
    }

    static String key(String host, String name) {
        return (host == null ? "" : host.toLowerCase(Locale.ROOT)) + "|" + name;
    }

    // ---------------------------------------------------------------- what is tracked

    /** Every bound cookie session. */
    List<SessionCookie> tracked() {
        List<SessionCookie> out = new ArrayList<>();
        for (TokenStore.Entry e : store.entries()) {
            SessionCookie c = e.cookie();
            if (c != null) {
                out.add(c);
            }
        }
        return out;
    }

    boolean tracks(String host, String name) {
        String wanted = key(host, name);
        for (SessionCookie c : tracked()) {
            if (key(c.host, c.name).equals(wanted)) {
                return true;
            }
        }
        return false;
    }

    /** Cookie names bound on any host: what the no-credentials probe has to remove. */
    Set<String> trackedNames() {
        Set<String> out = new LinkedHashSet<>();
        for (SessionCookie c : tracked()) {
            out.add(c.name);
        }
        return out;
    }

    boolean isEmpty() {
        return tracked().isEmpty();
    }

    /**
     * Binds a cookie in a request to a named session. Called from the context menu, which
     * is the only way a cookie session ever comes into being.
     */
    TokenStore.Entry bind(HttpRequest request, String name, String owner) {
        String host = hostOf(request);
        String value = parse(request.headerValue("Cookie")).get(name);
        if (value == null || value.isBlank()) {
            return null;
        }
        SessionCookie cookie = new SessionCookie(host, name, value, owner, null);
        store.observe(cookie, cookie.identity(), "bound by hand");
        TokenStore.Entry entry = store.get(cookie.identity());
        if (entry != null && (entry.alias == null || entry.alias.isBlank())) {
            entry.alias = cookie.owner;
        }
        reported.remove(key(host, name));
        log.accept("tracking " + name + " on " + host + " as '" + cookie.owner
                + "'. Its value is now followed through every rotation; add marker values"
                + " on the Identities tab to let leak detection work on this session.");
        return entry;
    }

    void forget(String identity) {
        store.forget(identity);
    }

    // ---------------------------------------------------------------- request side

    /**
     * The identity behind each tracked cookie value this request carries, as a map from
     * the value on the wire to the identity that owns it.
     */
    Map<String, String> inRequest(HttpRequest request) {
        Map<String, String> out = new LinkedHashMap<>();
        if (!config.trackCookies) {
            return out;
        }
        String host = hostOf(request);
        Map<String, String> carried = parse(request.headerValue("Cookie"));
        if (carried.isEmpty()) {
            return out;
        }
        for (TokenStore.Entry entry : store.entries()) {
            SessionCookie cookie = entry.cookie();
            if (cookie == null || !cookie.host.equals(host)) {
                continue;
            }
            String value = carried.get(cookie.name);
            // A value this session used to hold counts: a request captured before a
            // rotation is still this session's, and is exactly what wants refreshing.
            if (cookie.knew(value)) {
                out.put(value, entry.identity);
            }
        }
        return out;
    }

    /**
     * The substitutions that bring a request's tracked cookies up to date, or send it as
     * somebody else. {@code targetIdentity} null means "just refresh each one in place".
     */
    Map<String, String> swaps(HttpRequest request, String targetIdentity) {
        if (!config.trackCookies) {
            return new LinkedHashMap<>();
        }
        return swapsFor(parse(request.headerValue("Cookie")), hostOf(request), store.entries(),
                targetIdentity == null ? null : cookieOf(targetIdentity));
    }

    /**
     * Works out which cookie values to substitute, given what the request is carrying.
     *
     * <p>{@code wanted} null means bring each tracked cookie up to its session's current
     * value; otherwise every tracked cookie of the same name is replaced with that
     * session's value, which is what sends the request as another role.
     *
     * <p>Two rules keep this honest. A refresh only replaces a value the session is known
     * to have held at some point, so a cookie belonging to somebody we are not tracking is
     * never quietly hijacked. And no value shorter than {@link #MIN_VALUE_LENGTH} is
     * touched in either direction, because substitution is by value and a short string
     * could match unrelated text elsewhere in the request.
     */
    static Map<String, String> swapsFor(Map<String, String> carried, String host,
            List<TokenStore.Entry> entries, SessionCookie wanted) {
        Map<String, String> swaps = new LinkedHashMap<>();
        if (carried.isEmpty()) {
            return swaps;
        }
        for (TokenStore.Entry entry : entries) {
            SessionCookie cookie = entry.cookie();
            if (cookie == null || !cookie.host.equals(host)) {
                continue;
            }
            String onWire = carried.get(cookie.name);
            if (onWire == null || onWire.length() < MIN_VALUE_LENGTH) {
                continue;
            }
            SessionCookie target = wanted == null ? cookie : wanted;
            if (!target.name.equals(cookie.name) || !target.host.equals(host)) {
                continue;
            }
            if (wanted == null && !cookie.knew(onWire)) {
                continue;
            }
            if (!onWire.equals(target.value) && target.value.length() >= MIN_VALUE_LENGTH) {
                swaps.put(onWire, target.value);
            }
        }
        return swaps;
    }

    private SessionCookie cookieOf(String identity) {
        TokenStore.Entry e = store.get(identity);
        return e == null ? null : e.cookie();
    }

    /**
     * Decides which session a newly set cookie belongs to.
     *
     * <p>The session is the one whose value the initiating request was carrying: that
     * chain of custody is what keeps two roles logged into the same host apart. Where the
     * request carried nothing we recognise, which is what a fresh login looks like, the
     * new value is credited only when a single session tracks that cookie; with two in
     * play there is nothing to choose between them and guessing would silently swap the
     * operator's roles over.
     */
    static TokenStore.Entry creditTo(List<TokenStore.Entry> candidates, String valueOnWire) {
        if (candidates.isEmpty()) {
            return null;
        }
        if (valueOnWire != null) {
            for (TokenStore.Entry entry : candidates) {
                SessionCookie cookie = entry.cookie();
                if (cookie != null && cookie.knew(valueOnWire)) {
                    return entry;
                }
            }
        }
        return candidates.size() == 1 ? candidates.get(0) : null;
    }

    /** True when the request carries a tracked cookie that is not already the target's. */
    boolean wouldChange(HttpRequest request, String targetIdentity) {
        return !swaps(request, targetIdentity).isEmpty();
    }

    // ---------------------------------------------------------------- response side

    /**
     * Credits each rotated cookie to the session that earned it. Returns how many
     * sessions moved on.
     *
     * <p>The session is the one whose value the initiating request was carrying. Where
     * that is unknown, which is what a fresh login looks like, the new value is adopted
     * only when exactly one session tracks that cookie on that host: with two roles in
     * play there is nothing to choose between them, so it is reported instead.
     */
    int observeResponse(HttpRequest request, HttpResponse response) {
        if (!config.trackCookies || request == null || response == null || isEmpty()) {
            return 0;
        }
        String host = hostOf(request);
        List<String> headers = new ArrayList<>();
        for (HttpHeader h : response.headers()) {
            if ("Set-Cookie".equalsIgnoreCase(h.name())) {
                headers.add(h.value());
            }
        }
        if (headers.isEmpty()) {
            return 0;
        }
        Map<String, String> carried = parse(request.headerValue("Cookie"));
        int rotated = 0;

        for (SetCookies.Parsed set : SetCookies.all(headers, host, request.pathWithoutQuery())) {
            List<TokenStore.Entry> candidates = new ArrayList<>();
            for (TokenStore.Entry entry : store.entries()) {
                SessionCookie cookie = entry.cookie();
                if (cookie != null && cookie.name.equals(set.name) && cookie.host.equals(host)) {
                    candidates.add(entry);
                }
            }
            if (candidates.isEmpty()) {
                continue;
            }
            if (set.value.isBlank()) {
                continue;   // the server is clearing the cookie, not rotating it
            }

            TokenStore.Entry owner = creditTo(candidates, carried.get(set.name));
            if (owner == null) {
                String k = key(host, set.name);
                if (reported.add(k)) {
                    log.accept("a new " + set.name + " was set on " + host + " by a request"
                            + " carrying no session we know, and " + candidates.size()
                            + " sessions track that cookie. Not guessing which one it is:"
                            + " re-bind the role you want from a logged-in request.");
                }
                continue;
            }
            SessionCookie cookie = owner.cookie();
            if (cookie == null || set.value.equals(cookie.value)) {
                continue;
            }
            SessionCookie next = cookie.withValue(set.value,
                    SessionCookie.expiryOf(set.expires));
            if (store.observe(next, owner.identity, "Set-Cookie")) {
                rotated++;
                log.accept("rotated " + owner.name() + ": " + set.name + " on " + host
                        + " has a new value" + (next.expiresAt() == null ? ""
                            : ", expiring in " + next.secondsLeft() + "s"));
            }
        }
        return rotated;
    }
}
