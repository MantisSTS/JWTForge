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
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Replays each identity's refresh request shortly before its token expires, so a role
 * you are not actively browsing as is still usable when you come to swap into it.
 *
 * <p>Nothing is sent until the operator ticks keepalive for that identity, and three
 * replays in a row that fail to produce a newer token switch it off again.
 */
final class SessionKeeper {

    private static final int FAILURES_BEFORE_GIVING_UP = 3;
    private static final DateTimeFormatter CLOCK =
            DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneOffset.UTC);

    private final MontoyaApi api;
    private final Config config;
    private final TokenStore store;
    private final ForgeTab tab;
    private final ScheduledExecutorService executor;

    SessionKeeper(MontoyaApi api, Config config, TokenStore store, ForgeTab tab) {
        this.api = api;
        this.config = config;
        this.store = store;
        this.tab = tab;
        this.executor = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "jwt-forge-keeper");
            t.setDaemon(true);
            return t;
        });
    }

    void start() {
        executor.scheduleWithFixedDelay(this::tick, 5, 5, TimeUnit.SECONDS);
    }

    void stop() {
        executor.shutdownNow();
    }

    private void tick() {
        if (!config.enabled) {
            return;
        }
        for (TokenStore.Entry entry : store.entries()) {
            try {
                maybeRefresh(entry);
            } catch (Throwable t) {
                entry.keepAliveStatus = "error: " + t;
                api.logging().logToError("JWT Forge keepalive for " + entry.name() + ": " + t);
            }
        }
    }

    private void maybeRefresh(TokenStore.Entry entry) {
        HttpRequest refreshRequest = entry.refreshRequest;
        if (!entry.keepAlive || refreshRequest == null || entry.jwt == null) {
            return;
        }
        long now = System.currentTimeMillis();
        if (now - entry.lastKeepAliveMs < config.keepAliveMinGapSeconds * 1000L) {
            return;
        }
        Long secondsLeft = entry.jwt.secondsLeft();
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
        String before = entry.jwt.raw;

        // The bypass header stops our own handler from rewriting or role-swapping this
        // request. Burp strips it again on the way out.
        HttpRequest request = Freshen.refreshed(refreshRequest, store, config.volatileClaims())
                .withAddedHeader(Config.BYPASS_HEADER, "off");
        if (config.keepAliveUseCookieJar) {
            request = Cookies.refreshed(request, api.http().cookieJar().cookies());
        }

        HttpRequestResponse result = api.http().sendRequest(request,
                RequestOptions.requestOptions().withResponseTimeout(15000));
        entry.keepAlives.incrementAndGet();

        short status = result.hasResponse() ? result.response().statusCode() : (short) 0;
        if (result.hasResponse()) {
            learn(result.response());
        }

        boolean refreshed = entry.jwt != null && !entry.jwt.raw.equals(before);
        if (refreshed) {
            entry.keepAliveFailures = 0;
            Long left = entry.jwt.secondsLeft();
            entry.keepAliveStatus = "refreshed " + CLOCK.format(Instant.now())
                    + " (" + status + (left == null ? "" : ", " + left + "s left") + ")";
            tab.log("keepalive refreshed " + entry.name() + " via " + refreshRequest.method() + " "
                    + Jwt.trim(refreshRequest.pathWithoutQuery(), 50) + " -> " + status
                    + (left == null ? "" : ", good for another " + left + "s"));
        } else {
            entry.keepAliveFailures++;
            entry.keepAliveStatus = "no new token (" + status + ") x" + entry.keepAliveFailures;
            if (entry.keepAliveFailures >= FAILURES_BEFORE_GIVING_UP) {
                entry.keepAlive = false;
                entry.keepAliveStatus = "gave up after " + entry.keepAliveFailures
                        + " replays with no new token (" + status + ")";
                tab.log("keepalive off for " + entry.name() + ": " + entry.keepAliveFailures
                        + " replays of " + refreshRequest.method() + " "
                        + Jwt.trim(refreshRequest.pathWithoutQuery(), 50)
                        + " returned no newer token (last status " + status
                        + "). Log in again, or set the refresh request by hand.");
            }
        }
    }

    /** Picks up any token in the response, exactly as the response handler would. */
    private void learn(HttpResponse response) {
        StringBuilder text = new StringBuilder();
        for (HttpHeader h : response.headers()) {
            text.append(h.value()).append('\n');
        }
        text.append(response.bodyToString());
        for (String raw : Jwt.scan(text.toString())) {
            Jwt jwt = Jwt.parse(raw);
            if (jwt != null) {
                store.observe(jwt, jwt.identity(config.volatileClaims()), "keepalive response");
            }
        }
    }
}
