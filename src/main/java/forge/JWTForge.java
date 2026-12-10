package forge;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Keeps short-lived JWTs usable. Three jobs, in order of how often they fire:
 *
 * <ol>
 *   <li>learn every token on the wire and group it by the identity its claims describe,
 *       replacing a stale token with a newer issue of the same identity;</li>
 *   <li>on an explicit rule, send a request as a different identity, which is how a
 *       privilege boundary gets tested;</li>
 *   <li>replay each identity's refresh request before its token dies, so a role you are
 *       not browsing as is still usable when you want it.</li>
 * </ol>
 */
public class JWTForge implements BurpExtension {

    static final String NAME = "JWT Forge";
    static final String VERSION = "1.3";

    private MontoyaApi api;
    private Config config;
    private TokenStore store;
    private CookieTracker cookies;
    private ForgeTab tab;
    private Replayer replayer;
    private SessionKeeper keeper;

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        this.config = new Config(api.persistence().preferences());
        this.store = new TokenStore();

        api.extension().setName(NAME + " v" + VERSION);

        this.tab = new ForgeTab(api, config, store);
        this.cookies = new CookieTracker(store, config, tab::log);
        tab.wire(cookies);
        this.replayer = new Replayer(api, config, store, cookies, tab);
        this.keeper = new SessionKeeper(api, config, store, cookies, tab);
        tab.wire(replayer);

        api.userInterface().registerSuiteTab(NAME, tab);
        api.http().registerHttpHandler(new Handler());
        api.userInterface().registerContextMenuItemsProvider(
                new Menu(api, config, store, cookies, replayer, tab));

        replayer.start();
        keeper.start();
        api.extension().registerUnloadingHandler(() -> {
            replayer.stop();
            keeper.stop();
        });

        api.logging().logToOutput(NAME + " v" + VERSION + " loaded.");
        api.logging().logToOutput("Refreshing is on: a token is only ever replaced by a newer "
                + "issue of the same identity.");
        api.logging().logToOutput("Role swapping, shadow replay and keepalive all start switched "
                + "off, and each says so in the JWT Forge tab while it is running.");
        api.logging().logToOutput("Add the header '" + Config.BYPASS_HEADER
                + ": off' to any request to leave its tokens alone (the header is stripped).");
    }

    private final class Handler implements HttpHandler {

        @Override
        public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent request) {
            try {
                return onRequest(request);
            } catch (Throwable t) {
                api.logging().logToError("JWT Forge request handler: " + t);
                return RequestToBeSentAction.continueWith(request);
            }
        }

        @Override
        public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived response) {
            try {
                onResponse(response);
            } catch (Throwable t) {
                api.logging().logToError("JWT Forge response handler: " + t);
            }
            return ResponseReceivedAction.continueWith(response);
        }
    }

    private RequestToBeSentAction onRequest(HttpRequestToBeSent request) {
        boolean bypass = request.hasHeader(Config.BYPASS_HEADER);
        HttpRequest base = bypass ? request.withRemovedHeader(Config.BYPASS_HEADER) : request;

        if (!config.enabled) {
            return RequestToBeSentAction.continueWith(base);
        }
        if (config.onlyInScope && !request.isInScope()) {
            return RequestToBeSentAction.continueWith(base);
        }

        Set<String> raws = Jwt.scan(Rewriter.harvestable(request));
        // value on the wire -> identity, for each tracked session cookie this request holds
        Map<String, String> cookieIdentities = cookies.inRequest(request);
        if (raws.isEmpty() && cookieIdentities.isEmpty()) {
            return RequestToBeSentAction.continueWith(base);
        }

        ToolType tool = request.toolSource().toolType();
        Set<String> volatileClaims = config.volatileClaims();

        Map<String, Jwt> tokens = new LinkedHashMap<>();
        Map<String, String> identities = new LinkedHashMap<>();
        for (String raw : raws) {
            Jwt jwt = Jwt.parse(raw);
            if (jwt == null) {
                continue;
            }
            tokens.put(raw, jwt);
            identities.put(raw, jwt.identity(volatileClaims));
        }
        if (tokens.isEmpty() && cookieIdentities.isEmpty()) {
            return RequestToBeSentAction.continueWith(base);
        }

        if (config.learnsFrom(tool)) {
            for (Map.Entry<String, Jwt> e : tokens.entrySet()) {
                String identity = identities.get(e.getKey());
                if (store.observe(e.getValue(), identity, tool.toolName() + " request")) {
                    tab.log("learned " + e.getValue().label() + "  (" + tool.toolName()
                            + " request, " + ttl(e.getValue()) + ")");
                }
            }
        }

        if (config.learnsFrom(tool)) {
            for (String identity : cookieIdentities.values()) {
                TokenStore.Entry entry = store.get(identity);
                if (entry != null && entry.credential != null) {
                    // The value has not changed, so this only records that the session is
                    // still in use: it is what drives Seen and Last source in the table.
                    store.observe(entry.credential, identity, tool.toolName() + " request");
                }
            }
        }

        if (bypass) {
            return RequestToBeSentAction.continueWith(base);
        }

        Map<String, String> swaps = new LinkedHashMap<>();
        Set<String> refreshedNames = new TreeSet<>();
        Set<String> swappedNames = new TreeSet<>();

        for (Map.Entry<String, Jwt> e : tokens.entrySet()) {
            String raw = e.getKey();
            Jwt jwt = e.getValue();
            String own = identities.get(raw);
            SwapRule rule = config.matchingRule(own, tool);
            String target = rule == null ? own : rule.to;

            if (rule == null) {
                if (!config.rewritesIn(tool)) {
                    continue;
                }
                Credential fresher = store.fresherThan(own, jwt);
                if (fresher != null) {
                    swaps.put(raw, fresher.raw());
                    store.countSwap(own);
                    refreshedNames.add(store.name(own));
                }
            } else {
                Credential replacement = store.freshest(target);
                if (replacement != null && !replacement.raw().equals(raw)) {
                    swaps.put(raw, replacement.raw());
                    store.countSwap(target);
                    rule.used++;
                    swappedNames.add(store.name(target));
                }
            }
        }
        if (!cookieIdentities.isEmpty()) {
            // A rule beats a refresh, as it does for tokens, so role swapping is worked
            // out first and an in-place refresh only fills in what it did not touch.
            Map<String, String> ruled = new LinkedHashMap<>();
            for (String own : new LinkedHashSet<>(cookieIdentities.values())) {
                SwapRule rule = config.matchingRule(own, tool);
                if (rule == null) {
                    continue;
                }
                Map<String, String> asOther = cookies.swaps(request, rule.to);
                if (asOther.isEmpty()) {
                    continue;
                }
                ruled.putAll(asOther);
                rule.used++;
                store.countSwap(rule.to);
                swappedNames.add(store.name(rule.to));
            }
            swaps.putAll(ruled);

            if (config.rewritesIn(tool)) {
                for (Map.Entry<String, String> e : cookies.swaps(request, null).entrySet()) {
                    if (ruled.containsKey(e.getKey())) {
                        continue;
                    }
                    swaps.put(e.getKey(), e.getValue());
                    String own = cookieIdentities.get(e.getKey());
                    if (own != null) {
                        store.countSwap(own);
                        refreshedNames.add(store.name(own));
                    }
                }
            }
        }

        if (swaps.isEmpty()) {
            return RequestToBeSentAction.continueWith(base);
        }

        Rewriter.Result result = Rewriter.apply(base, swaps);
        if (result.swapped == 0) {
            return RequestToBeSentAction.continueWith(base);
        }

        String where = String.join(", ", result.places);
        String context = "[" + tool.toolName() + " " + request.method() + " "
                + Jwt.trim(request.pathWithoutQuery(), 60) + "]";
        if (!swappedNames.isEmpty()) {
            tab.log("SENT AS " + String.join(", ", swappedNames) + "  in " + where + "  " + context);
        }
        if (!refreshedNames.isEmpty()) {
            tab.log("refreshed " + String.join(", ", refreshedNames) + "  in " + where
                    + "  " + context);
        }

        if (!config.annotate) {
            return RequestToBeSentAction.continueWith(result.request);
        }
        String note = swappedNames.isEmpty()
                ? "JWT Forge: refreshed token in " + where
                : "JWT Forge: SENT AS " + String.join(", ", swappedNames) + " (" + where + ")";
        HighlightColor colour = swappedNames.isEmpty() ? HighlightColor.CYAN : HighlightColor.ORANGE;
        Annotations annotations = request.annotations();
        String existing = annotations.notes();
        String notes = existing == null || existing.isBlank() ? note : existing + " | " + note;
        return RequestToBeSentAction.continueWith(result.request,
                annotations.withNotes(notes).withHighlightColor(colour));
    }

    private void onResponse(HttpResponseReceived response) {
        HttpRequest initiating = response.initiatingRequest();
        boolean inScope = !config.onlyInScope || initiating == null
                || api.scope().isInScope(initiating.url());

        if (config.enabled && config.learnFromResponses && inScope) {
            StringBuilder text = new StringBuilder();
            for (HttpHeader h : response.headers()) {
                text.append(h.value()).append('\n');
            }
            text.append(response.bodyToString());

            ToolType tool = response.toolSource().toolType();
            String source = tool.toolName() + " response";
            for (String raw : Jwt.scan(text.toString())) {
                Jwt jwt = Jwt.parse(raw);
                if (jwt == null) {
                    continue;
                }
                String identity = jwt.identity(config.volatileClaims());
                if (store.observe(jwt, identity, source)) {
                    tab.log("learned " + jwt.label() + "  (" + source + ", " + ttl(jwt) + ")");
                    // This request produced a newer token, which makes it the best
                    // candidate for keeping the identity alive later on. Traffic we
                    // generated ourselves is not a candidate: it would make the keeper
                    // replay a shadow request, or nominate its own last attempt.
                    if (tool != ToolType.EXTENSIONS) {
                        store.noteRefreshRequest(identity, initiating, false);
                    }
                }
            }
        }

        if (config.enabled && inScope) {
            cookies.observeResponse(initiating, response);
        }

        if (config.enabled) {
            replayer.consider(response);
        }
    }

    private static String ttl(Jwt jwt) {
        Long left = jwt.secondsLeft();
        return left == null ? "no expiry" : "expires in " + left + "s";
    }
}
