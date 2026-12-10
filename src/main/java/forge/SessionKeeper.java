package forge;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Replays each identity's refresh request shortly before its token expires, so a role
 * you are not actively browsing as is still usable when you come to swap into it.
 *
 * <p>Nothing is sent until the operator ticks keepalive for that identity. A keepalive
 * that fails backs off rather than giving up: an overnight run should survive a dropped
 * VPN, a sleeping laptop or a provider having a bad minute, and only the operator
 * switches it off.
 */
final class SessionKeeper {

    /** After this many failures in a row the log says so once, loudly. */
    private static final int FAILURES_BEFORE_WARNING = 3;
    private static final long TICK_SECONDS = 5;
    /** A gap longer than this between ticks means the machine was not running. */
    private static final long SLEEP_GAP_MS = 60_000;
    private static final DateTimeFormatter CLOCK =
            DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneOffset.UTC);

    private final MontoyaApi api;
    private final Config config;
    private final TokenStore store;
    private final CookieTracker cookies;
    private final Detector detector;
    private final ForgeTab tab;
    private final ScheduledExecutorService executor;

    private volatile long lastTickMs;

    SessionKeeper(MontoyaApi api, Config config, TokenStore store, CookieTracker cookies,
            ForgeTab tab) {
        this.api = api;
        this.config = config;
        this.store = store;
        this.cookies = cookies;
        this.detector = new Detector(config);
        this.tab = tab;
        this.executor = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "jwt-forge-keeper");
            t.setDaemon(true);
            return t;
        });
    }

    void start() {
        lastTickMs = System.currentTimeMillis();
        executor.scheduleWithFixedDelay(this::tick, TICK_SECONDS, TICK_SECONDS, TimeUnit.SECONDS);
    }

    void stop() {
        executor.shutdownNow();
    }

    private void tick() {
        long now = System.currentTimeMillis();
        long sinceLastTick = now - lastTickMs;
        lastTickMs = now;

        // Nothing is scheduled while the host is suspended, so a token that should have
        // been refreshed at 02:00 simply was not. Say so: waking to a dead session with
        // a silent log is what makes this look like keepalive never ran.
        if (sinceLastTick > SLEEP_GAP_MS) {
            tab.log("keepalive paused for " + describe(sinceLastTick / 1000)
                    + " (Burp or the machine was suspended). Catching up now; any session"
                    + " whose refresh token expired in that window needs a fresh login.");
            for (TokenStore.Entry entry : store.entries()) {
                if (entry.keepAlive) {
                    entry.keepAliveFailures = 0;   // the gap was ours, not the server's
                }
            }
        }

        if (!config.enabled) {
            return;
        }
        for (TokenStore.Entry entry : store.entries()) {
            try {
                maybeRefresh(entry);
            } catch (Throwable t) {
                entry.keepAliveFailures++;
                entry.keepAliveStatus = "error: " + t + " (retrying in "
                        + backoffSeconds(entry) + "s)";
                api.logging().logToError("JWT Forge keepalive for " + entry.name() + ": " + t);
            }
        }
    }

    /** How long to wait after a failure: the gap doubles each time, up to the cap. */
    int backoffSeconds(TokenStore.Entry entry) {
        int base = Math.max(1, config.keepAliveMinGapSeconds);
        int failures = Math.min(entry.keepAliveFailures, 16);
        long gap = base * (1L << failures);
        return (int) Math.min(gap, Math.max(base, config.keepAliveMaxBackoffSeconds));
    }

    private void maybeRefresh(TokenStore.Entry entry) {
        HttpRequest refreshRequest = entry.refreshRequest;
        if (!entry.keepAlive || refreshRequest == null || entry.credential == null) {
            return;
        }
        long now = System.currentTimeMillis();
        if (now - entry.lastKeepAliveMs < backoffSeconds(entry) * 1000L) {
            return;
        }
        Long secondsLeft = entry.credential.secondsLeft();
        boolean due = secondsLeft == null
                ? now - entry.lastKeepAliveMs >= config.keepAliveNoExpiryIntervalSeconds * 1000L
                : secondsLeft <= config.keepAliveLeadSeconds;
        if (!due) {
            return;
        }
        if (config.onlyInScope && !api.scope().isInScope(refreshRequest.url())) {
            entry.keepAlive = false;
            entry.keepAliveStatus = "refresh request is out of scope";
            tab.log("keepalive off for " + entry.name() + ": its refresh request is out of scope");
            return;
        }

        entry.lastKeepAliveMs = now;
        String before = entry.credential.raw();
        Credential previous = entry.credential;

        // The bypass header stops our own handler from rewriting or role-swapping this
        // request. Burp strips it again on the way out.
        HttpRequest request = Freshen
                .refreshed(refreshRequest, store, cookies, config.volatileClaims())
                .withAddedHeader(Config.BYPASS_HEADER, "off");
        if (config.keepAliveUseCookieJar) {
            request = Cookies.refreshed(request, api.http().cookieJar().cookies());
        }

        HttpRequestResponse result = api.http().sendRequest(request,
                RequestOptions.requestOptions().withResponseTimeout(15000));
        entry.keepAlives.incrementAndGet();

        short status = result.hasResponse() ? result.response().statusCode() : (short) 0;
        Map<String, Jwt> learned = new LinkedHashMap<>();
        int storedCookies = 0;
        if (result.hasResponse()) {
            learned = learn(result.response());
            if (config.keepAliveStoreCookies) {
                storedCookies = storeCookies(result.response(), request);
            }
            // A rotated session cookie is this session moving on, exactly as a new token is.
            cookies.observeResponse(request, result.response());
        }

        TokenStore.Entry live = entry;
        boolean refreshed = entry.credential != null && !entry.credential.raw().equals(before);

        // An opaque session usually extends server-side with nothing new on the wire, so
        // "no new credential" cannot mean failure here. The response not looking like a
        // refusal is the only oracle there is.
        boolean opaque = previous instanceof SessionCookie;
        if (!refreshed && opaque && result.hasResponse()) {
            refreshed = !looksRefused(result.response(), status);
        }

        // The provider re-issued, but the new token's claims differ enough to fingerprint
        // as somebody else. Same subject and same kind of token means it is this session,
        // so carry the keepalive across rather than counting a failure and stalling.
        if (!refreshed && !opaque && config.keepAliveFollowReissue) {
            String reissued = reissueOf(previous instanceof Jwt p ? p : null, learned);
            if (reissued != null) {
                live = store.adopt(entry.identity, reissued);
                refreshed = live != null && live.credential != null;
                if (refreshed) {
                    tab.log("keepalive followed " + entry.name() + " to a re-issued token whose"
                            + " claims changed ("
                            + Jwt.describeDrift(previous instanceof Jwt j ? j : null, live.jwt())
                            + "). Requests still holding the old token are refreshed to it.");
                }
            }
        }
        if (live == null) {
            live = entry;
        }

        if (refreshed) {
            live.keepAliveFailures = 0;
            Long left = live.credential.secondsLeft();
            live.keepAliveStatus = "refreshed " + CLOCK.format(Instant.now())
                    + " (" + status + (left == null ? "" : ", " + left + "s left")
                    + (storedCookies > 0 ? ", " + storedCookies + " cookie"
                        + (storedCookies == 1 ? "" : "s") + " stored" : "") + ")";
            tab.log("keepalive refreshed " + live.name() + " via " + refreshRequest.method() + " "
                    + Jwt.trim(refreshRequest.pathWithoutQuery(), 50) + " -> " + status
                    + (left == null ? "" : ", good for another " + left + "s"));
        } else {
            entry.keepAliveFailures++;
            int retry = backoffSeconds(entry);
            entry.keepAliveStatus = "no new token (" + status + ") x" + entry.keepAliveFailures
                    + ", retrying in " + retry + "s";
            if (entry.keepAliveFailures == FAILURES_BEFORE_WARNING) {
                tab.log("keepalive for " + entry.name() + ": " + entry.keepAliveFailures
                        + " replays of " + refreshRequest.method() + " "
                        + Jwt.trim(refreshRequest.pathWithoutQuery(), 50)
                        + " returned no newer token (last status " + status + "). Still trying,"
                        + " backing off to " + retry + "s. If the provider rotates a refresh"
                        + " token in the body rather than a cookie, this cannot work: log in"
                        + " again and set the refresh request by hand.");
            }
        }
    }

    /**
     * Whether a keepalive response reads as a refusal. Used for opaque sessions, where
     * a successful extension leaves no trace in the response at all, so the only thing
     * that can be checked is that we were not bounced to a login.
     */
    private boolean looksRefused(HttpResponse response, short status) {
        if (status == 0 || status >= 500) {
            return true;
        }
        if (config.enforcedStatuses().contains((int) status)) {
            return true;
        }
        if (status >= 300 && status < 400) {
            String location = response.headerValue("Location");
            if (location != null && detector.looksLikeDenial(location)) {
                return true;
            }
        }
        return detector.looksLikeDenial(response.bodyToString());
    }

    /**
     * Picks the token in a keepalive response that is this session re-issued: same
     * subject, same kind of token, and newer than the one we hold.
     */
    static String reissueOf(Jwt previous, Map<String, Jwt> learned) {
        String subject = previous == null ? null : previous.subjectKey();
        if (subject == null) {
            return null;
        }
        String kind = previous.kindKey();
        String best = null;
        Jwt bestJwt = null;
        for (Map.Entry<String, Jwt> e : learned.entrySet()) {
            Jwt jwt = e.getValue();
            if (!subject.equals(jwt.subjectKey()) || !kind.equals(jwt.kindKey())) {
                continue;
            }
            if (!jwt.fresherThan(previous)) {
                continue;
            }
            if (bestJwt == null || jwt.fresherThan(bestJwt)) {
                best = e.getKey();
                bestJwt = jwt;
            }
        }
        return best;
    }

    /**
     * Puts the response's cookies into Burp's cookie jar. The jar watches only the tools
     * ticked in Burp's settings and never extension traffic, so without this a rotated
     * refresh cookie is lost and the next keepalive replays a spent one.
     */
    private int storeCookies(HttpResponse response, HttpRequest request) {
        String host = request.httpService() == null ? "" : request.httpService().host();
        if (host.isEmpty()) {
            return 0;
        }
        List<String> headers = new ArrayList<>();
        for (HttpHeader h : response.headers()) {
            if ("Set-Cookie".equalsIgnoreCase(h.name())) {
                headers.add(h.value());
            }
        }
        int stored = 0;
        for (SetCookies.Parsed cookie : SetCookies.all(headers, host,
                request.pathWithoutQuery())) {
            try {
                api.http().cookieJar().setCookie(cookie.name, cookie.value, cookie.path,
                        cookie.domain, cookie.expires);
                stored++;
            } catch (RuntimeException e) {
                api.logging().logToError("JWT Forge could not store cookie "
                        + cookie.name + ": " + e);
            }
        }
        return stored;
    }

    /** Picks up any token in the response, exactly as the response handler would. */
    private Map<String, Jwt> learn(HttpResponse response) {
        StringBuilder text = new StringBuilder();
        for (HttpHeader h : response.headers()) {
            text.append(h.value()).append('\n');
        }
        text.append(response.bodyToString());
        Map<String, Jwt> learned = new LinkedHashMap<>();
        for (String raw : Jwt.scan(text.toString())) {
            Jwt jwt = Jwt.parse(raw);
            if (jwt != null) {
                String identity = jwt.identity(config.volatileClaims());
                store.observe(jwt, identity, "keepalive response");
                learned.put(store.resolve(identity), jwt);
            }
        }
        return learned;
    }

    private static String describe(long seconds) {
        if (seconds < 120) {
            return seconds + "s";
        }
        if (seconds < 7200) {
            return (seconds / 60) + "m";
        }
        return (seconds / 3600) + "h " + ((seconds % 3600) / 60) + "m";
    }
}
