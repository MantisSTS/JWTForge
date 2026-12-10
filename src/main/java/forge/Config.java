package forge;

import burp.api.montoya.core.ToolType;
import burp.api.montoya.persistence.Preferences;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
import java.util.stream.Collectors;

/** Extension settings, persisted in the Burp project file. */
final class Config {

    /** Claims that are re-minted on every refresh and so cannot identify a principal. */
    static final Set<String> DEFAULT_VOLATILE = Collections.unmodifiableSet(new LinkedHashSet<>(
            Arrays.asList("iat", "exp", "nbf", "jti", "nonce", "auth_time", "sid",
                    "session_state", "session_id", "sessionid", "at_hash", "c_hash", "s_hash",
                    "rt_hash", "origin_jti", "event_id", "updated_at", "ath", "cnf",
                    "refresh_count", "token_id", "tid_nonce")));

    /** Add this header to a request to leave its tokens alone. The header is stripped. */
    static final String BYPASS_HEADER = "X-JWTForge";

    /**
     * Wording that means "you were refused", for apps that deny with a 200. Deliberately
     * phrase-level rather than single words, so an ordinary page mentioning "forbidden"
     * does not hide a real finding.
     */
    static final String DEFAULT_ENFORCEMENT = String.join("\n",
            "access (is )?denied",
            "not authori[sz]ed",
            "unauthori[sz]ed",
            "permission denied",
            "insufficient (privileges|permissions|rights|scope)",
            "you (do not|don't) have (permission|access|rights)",
            "must be (logged in|signed in|authenticated)",
            "\"(error|message)\"\\s*:\\s*\"[^\"]*forbidden");

    static final Set<String> SAFE_METHODS = Collections.unmodifiableSet(new LinkedHashSet<>(
            Arrays.asList("GET", "HEAD", "OPTIONS")));

    private final Preferences prefs;

    // Refreshing
    volatile boolean enabled = true;
    volatile boolean onlyInScope = true;
    volatile boolean learnFromResponses = true;
    volatile boolean annotate = true;

    // Role swapping
    volatile boolean swapEnabled = false;
    private final CopyOnWriteArrayList<SwapRule> swapRules = new CopyOnWriteArrayList<>();

    // Shadow replay
    volatile boolean replayEnabled = false;
    volatile boolean replaySafeMethodsOnly = true;
    volatile boolean replayDedupe = true;
    volatile int replayMaxRows = 500;

    // Detecting access control issues
    volatile boolean probeUnauthenticated = true;
    volatile double sameThreshold = 0.99;
    volatile double nearThreshold = 0.90;
    private volatile Set<Integer> enforcedStatuses = new LinkedHashSet<>(Arrays.asList(401, 403));
    private volatile List<Pattern> enforcementPatterns = compile(DEFAULT_ENFORCEMENT);

    /**
     * Follow opaque session cookies the operator has bound. Inert until one is bound,
     * so this is on by default.
     */
    volatile boolean trackCookies = true;

    // Keepalive
    volatile int keepAliveLeadSeconds = 60;
    volatile int keepAliveMinGapSeconds = 20;
    volatile int keepAliveNoExpiryIntervalSeconds = 120;
    /** Take cookie values from Burp's cookie jar, for providers that rotate refresh cookies. */
    volatile boolean keepAliveUseCookieJar = true;
    /**
     * Put cookies the keepalive response sets back into Burp's cookie jar. Without this
     * a rotated refresh cookie is lost, because the jar does not watch extension traffic.
     */
    volatile boolean keepAliveStoreCookies = true;
    /**
     * Follow a session whose re-issued token carries slightly different claims, as long
     * as it names the same subject and is the same kind of token.
     */
    volatile boolean keepAliveFollowReissue = true;
    /** How far a repeatedly failing keepalive backs off before it stops lengthening. */
    volatile int keepAliveMaxBackoffSeconds = 300;

    private volatile Set<ToolType> rewriteTools =
            EnumSet.of(ToolType.PROXY, ToolType.REPEATER, ToolType.INTRUDER, ToolType.SCANNER);
    private volatile Set<ToolType> learnRequestTools = EnumSet.of(ToolType.PROXY);
    private volatile Set<ToolType> swapTools = EnumSet.of(ToolType.REPEATER, ToolType.INTRUDER);
    private volatile Set<ToolType> replayTools = EnumSet.of(ToolType.PROXY);
    private volatile Set<String> volatileClaims = new LinkedHashSet<>(DEFAULT_VOLATILE);

    Config(Preferences prefs) {
        this.prefs = prefs;
        load();
    }

    Set<String> volatileClaims() {
        return volatileClaims;
    }

    Set<Integer> enforcedStatuses() {
        return enforcedStatuses;
    }

    List<Pattern> enforcementPatterns() {
        return enforcementPatterns;
    }

    String enforcedStatusesText() {
        return enforcedStatuses.stream().map(String::valueOf).collect(Collectors.joining(", "));
    }

    String enforcementPatternsText() {
        return enforcementPatterns.stream().map(Pattern::pattern)
                .collect(Collectors.joining("\n"));
    }

    void setEnforcedStatuses(String text) {
        Set<Integer> out = new LinkedHashSet<>();
        for (String part : text.split("[,\\s]+")) {
            String p = part.trim();
            if (p.isEmpty()) {
                continue;
            }
            try {
                out.add(Integer.parseInt(p));
            } catch (NumberFormatException ignored) {
                // not a status code; skip it
            }
        }
        enforcedStatuses = out;
        save();
    }

    /** Returns the lines that would not compile, so the UI can say which were dropped. */
    List<String> setEnforcementPatterns(String text) {
        List<String> bad = new ArrayList<>();
        List<Pattern> out = new ArrayList<>();
        for (String line : text.split("\n")) {
            String p = line.trim();
            if (p.isEmpty()) {
                continue;
            }
            try {
                out.add(Pattern.compile(p, Pattern.CASE_INSENSITIVE));
            } catch (PatternSyntaxException e) {
                bad.add(p);
            }
        }
        enforcementPatterns = out;
        save();
        return bad;
    }

    private static List<Pattern> compile(String text) {
        List<Pattern> out = new ArrayList<>();
        for (String line : text.split("\n")) {
            String p = line.trim();
            if (!p.isEmpty()) {
                out.add(Pattern.compile(p, Pattern.CASE_INSENSITIVE));
            }
        }
        return out;
    }

    boolean rewritesIn(ToolType t) {
        return rewriteTools.contains(t);
    }

    boolean learnsFrom(ToolType t) {
        return learnRequestTools.contains(t);
    }

    boolean swapsIn(ToolType t) {
        return swapTools.contains(t);
    }

    boolean replaysFrom(ToolType t) {
        return replayTools.contains(t);
    }

    boolean replayAllows(String method) {
        return !replaySafeMethodsOnly || SAFE_METHODS.contains(method.toUpperCase());
    }

    List<SwapRule> swapRules() {
        return swapRules;
    }

    void addSwapRule(SwapRule rule) {
        swapRules.add(rule);
    }

    void removeSwapRule(SwapRule rule) {
        swapRules.remove(rule);
    }

    void clearSwapRules() {
        swapRules.clear();
    }

    /** Any active rule at all, so the UI can shout when traffic is being altered. */
    boolean swapActive() {
        if (!swapEnabled) {
            return false;
        }
        for (SwapRule r : swapRules) {
            if (r.enabled && r.to != null) {
                return true;
            }
        }
        return false;
    }

    /**
     * The rule that decides what a token is sent as, or null to leave the token with its
     * own identity. Rules naming a specific source win over catch-all ones.
     */
    SwapRule matchingRule(String identity, ToolType tool) {
        if (!swapEnabled || !swapsIn(tool)) {
            return null;
        }
        for (SwapRule r : swapRules) {
            if (!r.isCatchAll() && r.matches(identity)) {
                return r;
            }
        }
        for (SwapRule r : swapRules) {
            if (r.isCatchAll() && r.matches(identity)) {
                return r;
            }
        }
        return null;
    }

    void setRewrite(ToolType t, boolean on) {
        rewriteTools = flip(rewriteTools, t, on);
        save();
    }

    void setLearn(ToolType t, boolean on) {
        learnRequestTools = flip(learnRequestTools, t, on);
        save();
    }

    void setSwapTool(ToolType t, boolean on) {
        swapTools = flip(swapTools, t, on);
        save();
    }

    void setReplayTool(ToolType t, boolean on) {
        replayTools = flip(replayTools, t, on);
        save();
    }

    private static Set<ToolType> flip(Set<ToolType> current, ToolType t, boolean on) {
        EnumSet<ToolType> s = EnumSet.noneOf(ToolType.class);
        s.addAll(current);
        if (on) {
            s.add(t);
        } else {
            s.remove(t);
        }
        return s;
    }

    /** Accepts a comma, space or newline separated list. */
    void setVolatileClaims(String text) {
        volatileClaims = parseClaims(text);
        save();
    }

    String volatileClaimsText() {
        return String.join(", ", new TreeSet<>(volatileClaims));
    }

    void save() {
        prefs.setBoolean("enabled", enabled);
        prefs.setBoolean("onlyInScope", onlyInScope);
        prefs.setBoolean("learnFromResponses", learnFromResponses);
        prefs.setBoolean("annotate", annotate);
        prefs.setBoolean("replaySafeMethodsOnly", replaySafeMethodsOnly);
        prefs.setBoolean("replayDedupe", replayDedupe);
        prefs.setInteger("replayMaxRows", replayMaxRows);
        prefs.setBoolean("probeUnauthenticated", probeUnauthenticated);
        prefs.setInteger("sameThresholdPct", (int) Math.round(sameThreshold * 100));
        prefs.setInteger("nearThresholdPct", (int) Math.round(nearThreshold * 100));
        prefs.setString("enforcedStatuses", enforcedStatusesText());
        prefs.setString("enforcementPatterns", enforcementPatternsText());
        prefs.setBoolean("trackCookies", trackCookies);
        prefs.setBoolean("keepAliveUseCookieJar", keepAliveUseCookieJar);
        prefs.setBoolean("keepAliveStoreCookies", keepAliveStoreCookies);
        prefs.setBoolean("keepAliveFollowReissue", keepAliveFollowReissue);
        prefs.setInteger("keepAliveMaxBackoffSeconds", keepAliveMaxBackoffSeconds);
        prefs.setInteger("keepAliveLeadSeconds", keepAliveLeadSeconds);
        prefs.setInteger("keepAliveMinGapSeconds", keepAliveMinGapSeconds);
        prefs.setString("rewriteTools", join(rewriteTools));
        prefs.setString("learnRequestTools", join(learnRequestTools));
        prefs.setString("swapTools", join(swapTools));
        prefs.setString("replayTools", join(replayTools));
        prefs.setString("volatileClaims", String.join(",", volatileClaims));
    }

    private void load() {
        enabled = bool("enabled", enabled);
        onlyInScope = bool("onlyInScope", onlyInScope);
        learnFromResponses = bool("learnFromResponses", learnFromResponses);
        annotate = bool("annotate", annotate);
        replaySafeMethodsOnly = bool("replaySafeMethodsOnly", replaySafeMethodsOnly);
        replayDedupe = bool("replayDedupe", replayDedupe);
        probeUnauthenticated = bool("probeUnauthenticated", probeUnauthenticated);
        sameThreshold = num("sameThresholdPct", (int) Math.round(sameThreshold * 100)) / 100.0;
        nearThreshold = num("nearThresholdPct", (int) Math.round(nearThreshold * 100)) / 100.0;
        String statuses = prefs.getString("enforcedStatuses");
        if (statuses != null && !statuses.isBlank()) {
            Set<Integer> out = new LinkedHashSet<>();
            for (String part : statuses.split("[,\\s]+")) {
                try {
                    out.add(Integer.parseInt(part.trim()));
                } catch (NumberFormatException ignored) {
                    // not a status code; skip it
                }
            }
            if (!out.isEmpty()) {
                enforcedStatuses = out;
            }
        }
        String patterns = prefs.getString("enforcementPatterns");
        if (patterns != null && !patterns.isBlank()) {
            try {
                enforcementPatterns = compile(patterns);
            } catch (PatternSyntaxException e) {
                enforcementPatterns = compile(DEFAULT_ENFORCEMENT);
            }
        }
        trackCookies = bool("trackCookies", trackCookies);
        keepAliveUseCookieJar = bool("keepAliveUseCookieJar", keepAliveUseCookieJar);
        keepAliveStoreCookies = bool("keepAliveStoreCookies", keepAliveStoreCookies);
        keepAliveFollowReissue = bool("keepAliveFollowReissue", keepAliveFollowReissue);
        keepAliveMaxBackoffSeconds = num("keepAliveMaxBackoffSeconds", keepAliveMaxBackoffSeconds);
        keepAliveLeadSeconds = num("keepAliveLeadSeconds", keepAliveLeadSeconds);
        keepAliveMinGapSeconds = num("keepAliveMinGapSeconds", keepAliveMinGapSeconds);
        replayMaxRows = num("replayMaxRows", replayMaxRows);
        rewriteTools = tools("rewriteTools", rewriteTools);
        learnRequestTools = tools("learnRequestTools", learnRequestTools);
        swapTools = tools("swapTools", swapTools);
        replayTools = tools("replayTools", replayTools);
        String s = prefs.getString("volatileClaims");
        if (s != null && !s.isBlank()) {
            volatileClaims = parseClaims(s);
        }
        // Swap rules and per-identity keepalive reference tokens from a live session,
        // so they are never restored: anything that sends traffic starts switched off.
    }

    private boolean bool(String key, boolean fallback) {
        Boolean b = prefs.getBoolean(key);
        return b == null ? fallback : b;
    }

    private int num(String key, int fallback) {
        Integer i = prefs.getInteger(key);
        return i == null ? fallback : i;
    }

    private Set<ToolType> tools(String key, Set<ToolType> fallback) {
        String s = prefs.getString(key);
        return s == null ? fallback : parse(s);
    }

    private static Set<String> parseClaims(String text) {
        Set<String> set = new LinkedHashSet<>();
        for (String part : text.split("[,\\s]+")) {
            String p = part.trim().toLowerCase();
            if (!p.isEmpty()) {
                set.add(p);
            }
        }
        return set;
    }

    private static String join(Set<ToolType> tools) {
        return tools.stream().map(Enum::name).collect(Collectors.joining(","));
    }

    private static EnumSet<ToolType> parse(String s) {
        EnumSet<ToolType> out = EnumSet.noneOf(ToolType.class);
        for (String part : s.split(",")) {
            String p = part.trim();
            if (p.isEmpty()) {
                continue;
            }
            try {
                out.add(ToolType.valueOf(p));
            } catch (IllegalArgumentException ignored) {
                // a tool type from a newer Burp; drop it
            }
        }
        return out;
    }
}
