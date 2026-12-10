package forge;

import burp.api.montoya.core.ToolType;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Exercises the identity/freshness logic without Burp. Run via test.sh. */
public final class SelfTest {

    private static int failures;

    public static void main(String[] args) {
        Set<String> vol = Config.DEFAULT_VOLATILE;

        String base = "{\"sub\":\"7f3a-user-1\",\"iss\":\"https://id.target.tld/realms/app\","
                + "\"aud\":\"app-api\",\"azp\":\"web\",\"preferred_username\":\"alice\","
                + "\"realm_access\":{\"roles\":[\"user\",\"viewer\"]},\"scope\":\"openid profile\"";

        Jwt t1 = jwt("RS256", base + ",\"iat\":1000,\"exp\":1360,\"jti\":\"aaa\",\"sid\":\"s1\"}");
        Jwt t2 = jwt("RS256", base + ",\"iat\":1300,\"exp\":1660,\"jti\":\"bbb\",\"sid\":\"s2\"}");
        // same claims, re-ordered keys and re-ordered role array: still the same principal
        Jwt t2b = jwt("RS256", "{\"exp\":1660,\"iat\":1300,\"jti\":\"ccc\",\"sid\":\"s3\","
                + "\"scope\":\"openid profile\",\"realm_access\":{\"roles\":[\"viewer\",\"user\"]},"
                + "\"preferred_username\":\"alice\",\"azp\":\"web\",\"aud\":\"app-api\","
                + "\"iss\":\"https://id.target.tld/realms/app\",\"sub\":\"7f3a-user-1\"}");

        eq("refresh of same identity matches", t1.identity(vol), t2.identity(vol));
        eq("key order and array order do not matter", t2.identity(vol), t2b.identity(vol));
        yes("later iat is fresher", t2.fresherThan(t1));
        no("earlier iat is not fresher", t1.fresherThan(t2));
        no("a token is not fresher than itself", t1.fresherThan(t1));

        // another user, and an escalated copy of the same user: must stay separate
        Jwt victim = jwt("RS256", base.replace("7f3a-user-1", "9b1c-user-2")
                .replace("alice", "bob") + ",\"iat\":1300,\"exp\":1660}");
        Jwt escalated = jwt("RS256", base.replace("[\"user\",\"viewer\"]", "[\"admin\"]")
                + ",\"iat\":1300,\"exp\":1660}");
        Jwt unsigned = jwtUnsigned("none", base + ",\"iat\":1300,\"exp\":1660}");

        not("a different sub is a different identity", t1.identity(vol), victim.identity(vol));
        not("added roles are a different identity", t1.identity(vol), escalated.identity(vol));
        not("alg:none copy is a different identity", t1.identity(vol), unsigned.identity(vol));

        // the store only ever hands back a newer issue of the same identity
        TokenStore store = new TokenStore();
        store.observe(t1, t1.identity(vol), "test");
        store.observe(victim, victim.identity(vol), "test");
        nul("nothing fresher known yet", store.fresherThan(t1.identity(vol), t1));
        store.observe(t2, t2.identity(vol), "test");
        Credential got = store.fresherThan(t1.identity(vol), t1);
        eq("stale token is offered the refreshed one", t2.raw, got == null ? "null" : got.raw());
        nul("victim token is never offered the attacker's", store.fresherThan(victim.identity(vol), victim));
        store.observe(t1, t1.identity(vol), "test");
        eq("an old sighting does not regress the store", t2.raw,
                store.get(t1.identity(vol)).credential.raw());
        store.get(t1.identity(vol)).pinned = true;
        nul("a pinned identity is left alone", store.fresherThan(t1.identity(vol), t1));

        // a hand-edited exp is only a volatile claim, so Repeater tampering is still refreshed
        Jwt tampered = jwt("RS256", base + ",\"iat\":1000,\"exp\":9999999999,\"jti\":\"aaa\"}");
        eq("exp tampering keeps the same identity", t1.identity(vol), tampered.identity(vol));

        // scanning
        String request = "GET /api/v2/orders?view=all HTTP/1.1\r\n"
                + "Host: target.tld\r\n"
                + "Authorization: Bearer " + t1.raw + "\r\n"
                + "Cookie: lang=en; access_token=" + t2.raw + "; other=x\r\n"
                + "X-Not-A-Jwt: eyNotBase64!!!.aaa.bbb\r\n"
                + "Referer: https://target.tld/app?id=QUJDREVGR0g.SUpLTE1OT1A.UVJTVA\r\n\r\n"
                + "{\"id_token\":\"" + t2b.raw + "\",\"nope\":\"not.a.jwt\"}";
        Set<String> found = Jwt.scan(request);
        eq("finds every token and nothing else", "3", String.valueOf(found.size()));
        yes("finds the header token", found.contains(t1.raw));
        yes("finds the cookie token", found.contains(t2.raw));
        yes("finds the body token", found.contains(t2b.raw));

        // expiry maths
        Jwt live = jwt("RS256", base + ",\"iat\":" + (now() - 60) + ",\"exp\":" + (now() + 300) + "}");
        Jwt dead = jwt("RS256", base + ",\"iat\":" + (now() - 600) + ",\"exp\":" + (now() - 60) + "}");
        no("live token is not expired", live.isExpired(0));
        yes("expired token is reported expired", dead.isExpired(0));
        yes("countdown is positive while live", live.secondsLeft() > 0);

        // an overridden volatile list
        Config.class.getName();
        Set<String> tight = Set.of("iat", "exp");
        not("jti counts when not marked volatile", t1.identity(tight), t2.identity(tight));

        // malformed input must never throw
        nul("two-part token without claims", Jwt.parse("eyJhbGciOiJub25lIn0"));
        nul("garbage is not a jwt", Jwt.parse("not.a.jwt"));
        nul("payload that is not json", Jwt.parse(b64("{\"alg\":\"none\"}") + "." + b64("hello") + "."));
        eq("scan tolerates null", "0", String.valueOf(Jwt.scan(null).size()));

        // rewriting a string body/header pair
        Map<String, String> swaps = new LinkedHashMap<>();
        swaps.put(t1.raw, t2.raw);
        String rewritten = request.replace(t1.raw, t2.raw);
        yes("replacement removes the stale token", !rewritten.contains(t1.raw));
        yes("replacement inserts the fresh token", rewritten.contains(t2.raw));
        eq("swap map size", "1", String.valueOf(swaps.size()));

        swapRules(t1, victim, escalated, vol);
        cookies();
        setCookies();
        reissue();
        cookieSessions();
        markers();
        similarity();
        detection();

        System.out.println(failures == 0 ? "\nALL CHECKS PASSED" : "\n" + failures + " CHECK(S) FAILED");
        System.exit(failures == 0 ? 0 : 1);
    }


    /** Role swapping: explicit, specific-rule-first, and inert until switched on. */
    private static void swapRules(Jwt attacker, Jwt victim, Jwt admin, java.util.Set<String> vol) {
        System.out.println("\n-- role swapping --");
        Config config = new Config(new FakePrefs());
        String a = attacker.identity(vol);
        String v = victim.identity(vol);
        String adm = admin.identity(vol);

        nul("no rules means no swapping", config.matchingRule(a, ToolType.REPEATER));

        SwapRule catchAll = new SwapRule(null, adm);
        config.addSwapRule(catchAll);
        nul("rules do nothing until swapping is enabled", config.matchingRule(a, ToolType.REPEATER));

        config.swapEnabled = true;
        eq("a catch-all rule sends any identity as the target", adm,
                target(config.matchingRule(a, ToolType.REPEATER)));
        eq("and applies to the victim too", adm,
                target(config.matchingRule(v, ToolType.REPEATER)));
        nul("but never rewrites the target's own token",
                config.matchingRule(adm, ToolType.REPEATER));
        nul("and only in the tools it is switched on for",
                config.matchingRule(a, ToolType.PROXY));

        SwapRule specific = new SwapRule(a, v);
        config.addSwapRule(specific);
        eq("a specific rule beats the catch-all", v,
                target(config.matchingRule(a, ToolType.REPEATER)));
        eq("other identities still hit the catch-all", adm,
                target(config.matchingRule(v, ToolType.REPEATER)));

        specific.enabled = false;
        eq("disabling a rule falls back to the catch-all", adm,
                target(config.matchingRule(a, ToolType.REPEATER)));
        yes("the banner knows swapping is live", config.swapActive());

        config.swapEnabled = false;
        no("and knows when it is not", config.swapActive());

        config.swapEnabled = true;
        config.setSwapTool(ToolType.PROXY, true);
        eq("a newly ticked tool takes effect", adm,
                target(config.matchingRule(a, ToolType.PROXY)));
        config.clearSwapRules();
        nul("clearing the rules stops everything", config.matchingRule(a, ToolType.PROXY));
        no("and the banner goes quiet", config.swapActive());

        // method filtering for shadow replay
        eq("GET is replayed by default", "true", String.valueOf(config.replayAllows("GET")));
        eq("DELETE is not", "false", String.valueOf(config.replayAllows("DELETE")));
        config.replaySafeMethodsOnly = false;
        eq("unless the operator says so", "true", String.valueOf(config.replayAllows("DELETE")));

        // settings survive a reload of the extension
        FakePrefs prefs = new FakePrefs();
        Config first = new Config(prefs);
        first.setVolatileClaims("iat, exp, my_rotating_claim");
        first.onlyInScope = false;
        first.keepAliveLeadSeconds = 45;
        first.save();
        Config second = new Config(prefs);
        yes("claim list is persisted", second.volatileClaims().contains("my_rotating_claim"));
        no("scope setting is persisted", second.onlyInScope);
        eq("keepalive lead time is persisted", "45", String.valueOf(second.keepAliveLeadSeconds));
        eq("but swap rules are never restored", "0", String.valueOf(second.swapRules().size()));
    }

    private static String target(SwapRule rule) {
        return rule == null ? "null" : rule.to;
    }



    /** Keepalive has to send the current refresh cookie, not the captured one. */
    private static void cookies() {
        System.out.println("\n-- cookie jar --");
        Map<String, String> jar = new LinkedHashMap<>();
        jar.put("refresh_token", "NEW-REFRESH");
        jar.put("lang", "en");

        eq("a rotated cookie is brought up to date",
                "lang=en; refresh_token=NEW-REFRESH; theme=dark",
                Cookies.mergeHeader("lang=en; refresh_token=OLD-REFRESH; theme=dark", jar));
        nul("an already-current header is left alone",
                Cookies.mergeHeader("lang=en; refresh_token=NEW-REFRESH", jar));
        nul("an empty jar changes nothing",
                Cookies.mergeHeader("refresh_token=OLD", Map.of()));
        eq("a valueless flag is preserved", "sticky; refresh_token=NEW-REFRESH",
                Cookies.mergeHeader("sticky; refresh_token=OLD", jar));
        eq("a value containing = survives", "refresh_token=NEW-REFRESH; sig=a=b=c",
                Cookies.mergeHeader("refresh_token=OLD; sig=a=b=c", jar));

        yes("an exact host matches", Cookies.domainMatches("id.target.tld", "id.target.tld"));
        yes("a dotted parent domain matches", Cookies.domainMatches("id.target.tld", ".target.tld"));
        yes("a bare parent domain matches", Cookies.domainMatches("id.target.tld", "target.tld"));
        no("a sibling domain does not", Cookies.domainMatches("id.target.tld", "api.other.tld"));
        no("a suffix that is not a label boundary does not",
                Cookies.domainMatches("eviltarget.tld", "target.tld"));
        no("an empty domain does not", Cookies.domainMatches("id.target.tld", ""));
    }


    /** The values that let a response betray whose data it is. */
    private static void markers() {
        System.out.println("\n-- identity markers --");
        Jwt alice = jwt("RS256", "{\"sub\":\"8c1d4e2a-9f33-4b71-a0c5-77e2d1b6f004\","
                + "\"email\":\"alice.hughes@target.tld\",\"preferred_username\":\"alice\","
                + "\"tenant_id\":\"acme-holdings\",\"name\":\"Alice Hughes\",\"uid\":7,"
                + "\"role\":\"admin\",\"iss\":\"https://id.target.tld\",\"iat\":1000,\"exp\":1360}");
        Jwt bob = jwt("RS256", "{\"sub\":\"b41f0d77-2c58-41aa-9f3e-0cc1a8e5d912\","
                + "\"email\":\"bob@target.tld\",\"preferred_username\":\"bobby\","
                + "\"tenant_id\":\"acme-holdings\",\"name\":\"Bob Stone\",\"uid\":8,"
                + "\"role\":\"user\",\"iss\":\"https://id.target.tld\",\"iat\":1000,\"exp\":1360}");

        Set<String> all = Markers.of(alice);
        yes("a uuid sub is a marker", all.contains("8c1d4e2a-9f33-4b71-a0c5-77e2d1b6f004"));
        yes("an email is a marker", all.contains("alice.hughes@target.tld"));
        yes("so is its local part, which is what pages render",
                all.contains("alice.hughes"));
        yes("a display name is a marker", all.contains("Alice Hughes"));
        no("a single digit id is not: it would match anything", all.contains("7"));
        no("the issuer is not a naming claim", all.contains("https://id.target.tld"));

        Set<String> distinctive = Markers.distinctive(alice, bob);
        yes("alice's own email stays", distinctive.contains("alice.hughes@target.tld"));
        no("the shared tenant is dropped", distinctive.contains("acme-holdings"));

        Jwt plain = jwt("RS256", "{\"scope\":\"read\",\"client_id\":\"svc\",\"iat\":1,\"exp\":9}");
        yes("a token with no naming claims yields no markers", Markers.of(plain).isEmpty());

        String page = "<h1>Welcome Alice Hughes</h1><p>alice.hughes@target.tld</p>";
        eq("every marker in a body is found, regardless of case", "4",
                String.valueOf(Markers.foundIn(page.toUpperCase(), distinctive).size()));
        yes("including the email local part on its own",
                Markers.foundIn("rendered by alice.hughes", distinctive)
                        .contains("alice.hughes"));
        eq("and nothing is found in an unrelated page", "0",
                String.valueOf(Markers.foundIn("<h1>Welcome Bob Stone</h1>", distinctive).size()));
        eq("an empty body finds nothing", "0",
                String.valueOf(Markers.foundIn("", distinctive).size()));
    }

    private static void similarity() {
        System.out.println("\n-- similarity --");
        eq("identical bodies score 1.00", "100", pct(Similarity.of("alpha beta", "alpha beta")));
        eq("a reordered body still scores 1.00", "100",
                pct(Similarity.of("alpha beta gamma", "gamma alpha beta")));
        eq("nothing in common scores 0", "0", pct(Similarity.of("alpha", "omega")));
        eq("two empty bodies are equal", "100", pct(Similarity.of("", "")));
        eq("an empty body against content scores 0", "0", pct(Similarity.of("", "alpha")));
        eq("null is handled", "0", pct(Similarity.of(null, "alpha")));
        yes("the same template with one value changed scores high",
                Similarity.of("<h1>Dashboard</h1><p>Owner: alice</p><ul><li>a<li>b<li>c</ul>",
                        "<h1>Dashboard</h1><p>Owner: bob</p><ul><li>a<li>b<li>c</ul>") > 0.8);
        yes("a login page against a dashboard scores low",
                Similarity.of("<h1>Dashboard</h1><p>Owner: alice</p><table>rows</table>",
                        "<h1>Sign in</h1><form><input name=password></form>") < 0.3);
    }

    private static String pct(double v) {
        return String.valueOf((int) Math.round(v * 100));
    }

    /** The verdicts, in the order the detector weighs its evidence. */
    private static void detection() {
        System.out.println("\n-- access control verdicts --");
        Config config = new Config(new FakePrefs());
        Detector detector = new Detector(config);

        Set<String> aliceOnly = Set.of("alice.hughes@target.tld", "Alice Hughes");
        Set<String> bobOnly = Set.of("bob@target.tld", "Bob Stone");
        String aliceRecord = "{\"owner\":\"Alice Hughes\",\"email\":\"alice.hughes@target.tld\","
                + "\"balance\":4210}";
        String bobRecord = "{\"owner\":\"Bob Stone\",\"email\":\"bob@target.tld\","
                + "\"balance\":15}";

        verdict(detector, "the other role receives the subject's record", Detector.Verdict.LEAK,
                sample(200, aliceRecord), sample(200, aliceRecord), null, aliceOnly, bobOnly);
        verdict(detector, "a 403 to the other role is enforcement", Detector.Verdict.ENFORCED,
                sample(200, aliceRecord), sample(403, "{\"error\":\"nope\"}"), null,
                aliceOnly, bobOnly);
        verdict(detector, "a denial worded in a 200 is enforcement too",
                Detector.Verdict.ENFORCED, sample(200, aliceRecord),
                sample(200, "{\"message\":\"Access denied for this resource\"}"), null,
                aliceOnly, bobOnly);
        verdict(detector, "a leak outranks a denial message, so a real bug is never masked",
                Detector.Verdict.LEAK, sample(200, aliceRecord),
                sample(200, "{\"message\":\"not authorized\",\"owner\":\"Alice Hughes\"}"), null,
                aliceOnly, bobOnly);
        verdict(detector, "the other role getting its own record is correctly scoped",
                Detector.Verdict.SCOPED, sample(200, aliceRecord), sample(200, bobRecord), null,
                aliceOnly, bobOnly);
        verdict(detector, "an endpoint that answers with no credentials is public",
                Detector.Verdict.PUBLIC, sample(200, aliceRecord), sample(200, aliceRecord),
                sample(200, aliceRecord), Set.of(), Set.of());
        verdict(detector, "but a 401 to no credentials is not public",
                Detector.Verdict.SAME, sample(200, aliceRecord), sample(200, aliceRecord),
                sample(401, ""), Set.of(), Set.of());
        verdict(detector, "a leak is still a leak when the endpoint is public too",
                Detector.Verdict.LEAK, sample(200, aliceRecord), sample(200, aliceRecord),
                sample(200, aliceRecord), aliceOnly, bobOnly);
        verdict(detector, "identical bodies with no markers to go on need an eyeball",
                Detector.Verdict.SAME, sample(200, aliceRecord), sample(200, aliceRecord), null,
                Set.of(), Set.of());
        verdict(detector, "a mostly identical body is flagged as near",
                Detector.Verdict.NEAR, sample(200, "aa bb cc dd ee ff gg hh ii jj kk ll mm nn oo "
                        + "pp qq rr ss tt uu vv ww xx yy zz a1 b1 c1 d1 e1 f1 g1 h1 i1 j1 k1"),
                sample(200, "aa bb cc dd ee ff gg hh ii jj kk ll mm nn oo pp qq rr ss tt uu vv "
                        + "ww xx yy zz a1 b1 c1 d1 e1 f1 g1 h1 i1 j1 zz9"), null,
                Set.of(), Set.of());
        verdict(detector, "a substantially different body is low priority",
                Detector.Verdict.SAME_STATUS, sample(200, aliceRecord),
                sample(200, "<html><body><h1>Nothing here</h1></body></html>"), null,
                Set.of(), Set.of());
        verdict(detector, "a status change is just different", Detector.Verdict.DIFFERENT,
                sample(200, aliceRecord), sample(302, ""), null, Set.of(), Set.of());
        verdict(detector, "two empty responses prove nothing", Detector.Verdict.SAME_STATUS,
                sample(204, ""), sample(204, ""), null, Set.of(), Set.of());
        verdict(detector, "nothing to conclude if the subject's own request failed",
                Detector.Verdict.ORIGINAL_FAILED, sample(404, "no"), sample(404, "no"), null,
                aliceOnly, bobOnly);

        verdict(detector, "a manual replay with no original response says so",
                Detector.Verdict.ORIGINAL_FAILED, sample(0, ""), sample(200, aliceRecord), null,
                aliceOnly, bobOnly);

        Detector.Assessment error = detector.judge(sample(200, aliceRecord), null, null,
                Set.of(), Set.of());
        eq("no response is an error, not a pass", "ERROR", error.verdict.name());

        // what the operator sees
        Detector.Assessment leak = detector.judge(sample(200, aliceRecord),
                sample(200, aliceRecord), null, aliceOnly, bobOnly);
        yes("the leak explains which value gave it away",
                leak.detail().contains("alice.hughes@target.tld"));
        yes("and says the value is in the subject's response as well",
                leak.detail().toLowerCase().contains("subject's response"));
        yes("every verdict reports both statuses", leak.detail().contains("subject got 200"));
        yes("the leaked values are available for reporting",
                leak.leaked.contains("alice.hughes@target.tld"));

        Detector.Assessment same = detector.judge(sample(200, aliceRecord),
                sample(200, aliceRecord), null, Set.of(), Set.of());
        yes("a bare SAME admits it could not confirm a leak from content",
                same.detail().contains("could not be confirmed"));

        // only the verdicts worth attention are flagged
        yes("a leak is flagged", Detector.Verdict.LEAK.flagged());
        yes("so is a public endpoint", Detector.Verdict.PUBLIC.flagged());
        no("enforcement is not", Detector.Verdict.ENFORCED.flagged());
        no("nor is correctly scoped data", Detector.Verdict.SCOPED.flagged());

        // operator-tuned detection
        config.setEnforcedStatuses("418");
        verdict(detector, "a configured status becomes enforcement", Detector.Verdict.ENFORCED,
                sample(200, aliceRecord), sample(418, "teapot"), null, Set.of(), Set.of());
        config.setEnforcementPatterns("computer says no");
        verdict(detector, "a configured phrase becomes enforcement", Detector.Verdict.ENFORCED,
                sample(200, aliceRecord), sample(200, "Computer Says No"), null,
                Set.of(), Set.of());
        verdict(detector, "and the default phrases no longer apply", Detector.Verdict.SAME_STATUS,
                sample(200, aliceRecord), sample(200, "{\"message\":\"Access denied\"}"), null,
                Set.of(), Set.of());
        yes("a pattern that cannot compile is reported, not swallowed",
                config.setEnforcementPatterns("valid\na[a-").contains("a[a-"));
        eq("and the ones that do compile are kept", "1",
                String.valueOf(config.enforcementPatterns().size()));
        config.nearThreshold = 0.1;
        verdict(detector, "a loosened threshold catches more", Detector.Verdict.NEAR,
                sample(200, "alpha beta gamma delta epsilon zeta eta theta iota kappa"),
                sample(200, "alpha beta gamma lambda mu nu xi omicron pi rho sigma"),
                null, Set.of(), Set.of());
        config.nearThreshold = 0.9;
        verdict(detector, "and a tightened one catches less", Detector.Verdict.SAME_STATUS,
                sample(200, "alpha beta gamma delta epsilon zeta eta theta iota kappa"),
                sample(200, "alpha beta gamma lambda mu nu xi omicron pi rho sigma"),
                null, Set.of(), Set.of());
    }

    private static Detector.Sample sample(int status, String body) {
        return new Detector.Sample((short) status, body.length(), body);
    }

    private static void verdict(Detector detector, String what, Detector.Verdict expected,
                                Detector.Sample original, Detector.Sample replay,
                                Detector.Sample unauth, Set<String> subjectMarkers,
                                Set<String> attackerMarkers) {
        Detector.Assessment a = detector.judge(original, replay, unauth, subjectMarkers,
                attackerMarkers);
        eq(what, expected.name(), a.verdict.name());
    }

    private static long now() {
        return System.currentTimeMillis() / 1000L;
    }

    private static Jwt jwt(String alg, String payload) {
        String raw = b64("{\"alg\":\"" + alg + "\",\"typ\":\"JWT\",\"kid\":\"k1\"}")
                + "." + b64(payload) + "." + b64("signature-" + payload.hashCode());
        Jwt j = Jwt.parse(raw);
        if (j == null) {
            throw new IllegalStateException("fixture did not parse: " + payload);
        }
        return j;
    }

    private static Jwt jwtUnsigned(String alg, String payload) {
        String raw = b64("{\"alg\":\"" + alg + "\",\"typ\":\"JWT\",\"kid\":\"k1\"}") + "." + b64(payload) + ".";
        return Jwt.parse(raw);
    }

    private static String b64(String s) {
        return Base64.getUrlEncoder().withoutPadding()
                .encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }


    /** Parsing the Set-Cookie headers a keepalive response rotates its refresh token in. */
    private static void setCookies() {
        System.out.println("\n-- set-cookie --");

        SetCookies.Parsed p = SetCookies.parse(
                "refresh_token=ROTATED-2; Path=/auth; Domain=.target.tld; HttpOnly; Secure; "
                + "SameSite=None; Max-Age=3600", "id.target.tld", "/auth/token");
        eq("name is read", "refresh_token", p.name);
        eq("value is read", "ROTATED-2", p.value);
        eq("path attribute wins over the default", "/auth", p.path);
        eq("a leading dot is dropped from the domain", "target.tld", p.domain);
        yes("Max-Age becomes an expiry in the future",
                p.expires != null && p.expires.isAfter(java.time.ZonedDateTime.now()));

        SetCookies.Parsed bare = SetCookies.parse("session=abc", "app.target.tld", "/a/b/c");
        eq("a cookie with no attributes defaults its domain to the host",
                "app.target.tld", bare.domain);
        eq("default path drops the last segment", "/a/b", bare.path);
        nul("a session cookie has no expiry", bare.expires);
        eq("default path of a top-level request is root", "/", SetCookies.defaultPath("/token"));
        eq("default path of an empty path is root", "/", SetCookies.defaultPath(null));

        SetCookies.Parsed expires = SetCookies.parse(
                "a=b; Expires=Wed, 09 Jun 2027 10:18:14 GMT", "target.tld", "/");
        yes("an Expires date is parsed", expires.expires != null);

        // A value containing '=' (base64 padding) must survive intact.
        eq("padding in the value is kept", "eyJhIjoxfQ==",
                SetCookies.parse("t=eyJhIjoxfQ==; Path=/", "target.tld", "/").value);

        nul("a header with no pair yields nothing",
                SetCookies.parse("HttpOnly; Secure", "target.tld", "/"));
        nul("an empty header yields nothing", SetCookies.parse("", "target.tld", "/"));
        eq("every cookie in a response is read", "2", String.valueOf(SetCookies.all(
                java.util.Arrays.asList("a=1", "b=2; Path=/x"), "target.tld", "/").size()));
    }

    /** Following a session whose re-issued token carries slightly different claims. */
    private static void reissue() {
        System.out.println("\n-- re-issued tokens --");

        String who = "\"sub\":\"7f3a-user-1\",\"aud\":\"app-api\",\"azp\":\"web\","
                + "\"iss\":\"https://id.target.tld/realms/app\"";
        // The first token is from a fresh login, so it carries amr and acr.
        Jwt login = jwt("RS256", "{" + who + ",\"amr\":[\"pwd\",\"mfa\"],\"acr\":\"2\","
                + "\"iat\":1000,\"exp\":1360}");
        // The refresh drops both, which changes the identity fingerprint.
        Jwt refreshed = jwt("RS256", "{" + who + ",\"iat\":1300,\"exp\":1660}");
        Jwt otherUser = jwt("RS256", "{\"sub\":\"9b1c-user-2\",\"aud\":\"app-api\","
                + "\"azp\":\"web\",\"iss\":\"https://id.target.tld/realms/app\","
                + "\"iat\":1300,\"exp\":1660}");
        // Issued in the same response, same person, but a different kind of token.
        Jwt idToken = jwt("RS256", "{\"sub\":\"7f3a-user-1\",\"aud\":\"web-client\","
                + "\"azp\":\"web\",\"iss\":\"https://id.target.tld/realms/app\","
                + "\"iat\":1300,\"exp\":1660}");

        not("dropping amr and acr changes the fingerprint",
                login.identity(Config.DEFAULT_VOLATILE), refreshed.identity(Config.DEFAULT_VOLATILE));
        eq("but the subject key is unchanged", login.subjectKey(), refreshed.subjectKey());
        not("a different user has a different subject key",
                login.subjectKey(), otherUser.subjectKey());
        eq("the same kind of token", login.kindKey(), refreshed.kindKey());
        not("an id_token is a different kind", login.kindKey(), idToken.kindKey());

        Map<String, Jwt> learned = new LinkedHashMap<>();
        learned.put("id-of-refreshed", refreshed);
        learned.put("id-of-idtoken", idToken);
        learned.put("id-of-other", otherUser);
        eq("the re-issue of this session is picked out",
                "id-of-refreshed", SessionKeeper.reissueOf(login, learned));

        Map<String, Jwt> onlyOthers = new LinkedHashMap<>();
        onlyOthers.put("id-of-idtoken", idToken);
        onlyOthers.put("id-of-other", otherUser);
        nul("nobody else's token is adopted", SessionKeeper.reissueOf(login, onlyOthers));

        Map<String, Jwt> stale = new LinkedHashMap<>();
        stale.put("id-of-stale", jwt("RS256", "{" + who + ",\"iat\":500,\"exp\":860}"));
        nul("an older token is not adopted", SessionKeeper.reissueOf(login, stale));

        Jwt anonymous = jwt("RS256", "{\"iss\":\"https://id.target.tld\",\"iat\":1000}");
        Map<String, Jwt> any = new LinkedHashMap<>();
        any.put("id-of-refreshed", refreshed);
        nul("a token naming no subject adopts nothing",
                SessionKeeper.reissueOf(anonymous, any));

        yes("the drift is described for the log",
                Jwt.describeDrift(login, refreshed).contains("-amr")
                        && Jwt.describeDrift(login, refreshed).contains("-acr"));
        eq("identical claims are reported as such", "identical claims",
                Jwt.describeDrift(refreshed, refreshed));

        // The store follows the redirect, so a request still holding the old token is
        // refreshed to the new one instead of being left to expire.
        TokenStore store = new TokenStore();
        String oldId = login.identity(Config.DEFAULT_VOLATILE);
        String newId = refreshed.identity(Config.DEFAULT_VOLATILE);
        store.observe(login, oldId, "test");
        store.get(oldId).keepAlive = true;
        store.get(oldId).alias = "alice";
        store.observe(refreshed, newId, "test");
        store.adopt(oldId, newId);
        eq("the old fingerprint now resolves to the re-issue", newId, store.resolve(oldId));
        eq("a request holding the old token is refreshed to the new one",
                refreshed.raw, store.fresherThan(oldId, login).raw());
        yes("keepalive carries across", store.get(oldId).keepAlive);
        eq("so does the operator's name for it", "alice", store.get(oldId).name());
        eq("the two entries have become one", "1", String.valueOf(store.size()));
    }

    /** Following opaque session cookies as sessions. */
    private static void cookieSessions() {
        System.out.println("\n-- cookie sessions --");

        SessionCookie clerk = new SessionCookie("app.target.tld", "JSESSIONID",
                "A1B2C3D4E5F6A7B8", "clerk", null);
        SessionCookie supervisor = new SessionCookie("app.target.tld", "JSESSIONID",
                "99887766554433221", "supervisor", null);

        not("two roles on the same host and cookie are different identities",
                clerk.identity(), supervisor.identity());
        eq("the identity does not contain the value, so it survives rotation",
                clerk.identity(), clerk.withValue("ZZZZZZZZZZZZ", null).identity());
        eq("the owner's name is part of the identity",
                "cookie|app.target.tld|JSESSIONID|clerk", clerk.identity());
        eq("the cookie renders as a pair", "JSESSIONID=A1B2C3D4E5F6A7B8", clerk.pair());
        nul("an opaque value admits no issue time", clerk.issuedAt());
        nul("nor an expiry, unless Set-Cookie said", clerk.expiresAt());

        // Rotation: a value the server has just set always wins, even if its expiry is
        // shorter than the one it replaces. Ordering on expiry would refuse that.
        SessionCookie rotated = clerk.withValue("NEWVALUE12345678", 1000L);
        yes("a rotated value is fresher", rotated.fresherThan(clerk));
        no("and the old one is not fresher than it", clerk.fresherThan(rotated));
        no("the same value again is not a rotation", clerk.withValue(clerk.value, null)
                .fresherThan(clerk));
        SessionCookie shorterExpiry = rotated.withValue("THIRDVALUE123456", 10L);
        yes("a rotation that shortens the expiry is still accepted",
                shorterExpiry.fresherThan(rotated));

        // Markers are typed in by the operator, because the credential names nobody.
        yes("an opaque cookie offers no markers of its own", Markers.of(clerk).isEmpty());
        clerk.addMarkers(Set.of("alice.hughes@target.tld", "Alice Hughes", "a"));
        Set<String> markers = Markers.of(clerk);
        yes("a typed-in email is usable", markers.contains("alice.hughes@target.tld"));
        yes("so is its local part", markers.contains("alice.hughes"));
        yes("a display name is usable", markers.contains("Alice Hughes"));
        no("a one-character value is refused, as it would match anything",
                markers.contains("a"));
        supervisor.addMarkers(Set.of("Alice Hughes", "super.visor@target.tld"));
        Set<String> only = Markers.distinctive(clerk, supervisor);
        no("a value both roles share is not distinctive", only.contains("Alice Hughes"));
        yes("one only the subject has is", only.contains("alice.hughes@target.tld"));

        // Cookie header parsing.
        Map<String, String> carried = CookieTracker.parse(
                "JSESSIONID=A1B2C3D4E5F6A7B8; theme=dark; csrf=xyz");
        eq("the session cookie is read", "A1B2C3D4E5F6A7B8", carried.get("JSESSIONID"));
        eq("every cookie is read", "3", String.valueOf(carried.size()));
        eq("a value containing = survives", "a=b",
                CookieTracker.parse("x=a=b").get("x"));
        yes("an empty header parses to nothing", CookieTracker.parse("").isEmpty());
        yes("a null header parses to nothing", CookieTracker.parse(null).isEmpty());

        // Chain of custody: whoever was carrying the old value earned the new one.
        TokenStore.Entry clerkRow = new TokenStore.Entry(clerk.identity(), clerk);
        TokenStore.Entry supervisorRow = new TokenStore.Entry(supervisor.identity(), supervisor);
        List<TokenStore.Entry> both = List.of(clerkRow, supervisorRow);
        eq("a rotation is credited to the session that was carrying the old value",
                clerk.identity(), CookieTracker.creditTo(both, clerk.value).identity);
        eq("and the other role's rotation goes to the other role",
                supervisor.identity(), CookieTracker.creditTo(both, supervisor.value).identity);
        nul("with two roles in play and no value to go on, nothing is guessed",
                CookieTracker.creditTo(both, null));
        nul("an unrecognised value is not credited either",
                CookieTracker.creditTo(both, "SOMEONEELSESVALUE"));
        eq("but a single tracked session claims a login it cannot have been carrying",
                clerk.identity(), CookieTracker.creditTo(List.of(clerkRow), null).identity);
        nul("no candidates means nothing to credit",
                CookieTracker.creditTo(List.of(), clerk.value));

        // Substitution: refreshing in place.
        TokenStore.Entry movedOn = new TokenStore.Entry(clerk.identity(),
                clerk.withValue("ROTATEDVALUE0001", null));
        Map<String, String> refresh = CookieTracker.swapsFor(carried, "app.target.tld",
                List.of(movedOn), null);
        eq("a stale cookie is brought up to the session's current value",
                "ROTATEDVALUE0001", refresh.get("A1B2C3D4E5F6A7B8"));
        eq("and nothing else is touched", "1", String.valueOf(refresh.size()));
        yes("a cookie already current is left alone", CookieTracker.swapsFor(carried,
                "app.target.tld", List.of(clerkRow), null).isEmpty());
        yes("a different host is left alone", CookieTracker.swapsFor(carried,
                "other.target.tld", List.of(movedOn), null).isEmpty());

        // A value we do not recognise is never refreshed: it belongs to somebody we are
        // not tracking, and replacing it would hijack a session by accident.
        Map<String, String> stranger = CookieTracker.parse("JSESSIONID=STRANGERVALUE999");
        yes("an unknown value is not refreshed",
                CookieTracker.swapsFor(stranger, "app.target.tld", List.of(movedOn), null)
                        .isEmpty());

        // Substitution: sending as another role.
        Map<String, String> as = CookieTracker.swapsFor(carried, "app.target.tld", both, supervisor);
        eq("the subject's cookie is replaced with the other role's",
                supervisor.value, as.get(clerk.value));
        yes("sending as a role whose cookie is already there changes nothing",
                CookieTracker.swapsFor(CookieTracker.parse("JSESSIONID=" + supervisor.value),
                        "app.target.tld", both, supervisor).isEmpty());

        // Short values are never substituted in either direction.
        SessionCookie tiny = new SessionCookie("app.target.tld", "s", "abc", "tiny", null);
        TokenStore.Entry tinyRow = new TokenStore.Entry(tiny.identity(),
                tiny.withValue("xyz", null));
        yes("a value too short to be distinctive is not substituted",
                CookieTracker.swapsFor(CookieTracker.parse("s=abc"), "app.target.tld",
                        List.of(tinyRow), null).isEmpty());
        yes("nor is a long one replaced by a short one", CookieTracker.swapsFor(
                carried, "app.target.tld", List.of(clerkRow), tiny).isEmpty());

        // Value history: a request captured before a rotation is still this session's.
        SessionCookie third = rotated.withValue("THIRDVALUE123456", null);
        yes("the session still recognises the value it was bound with",
                third.knew(clerk.value));
        yes("and the one in between", third.knew(rotated.value));
        yes("and its current one", third.knew(third.value));
        no("but not a stranger's", third.knew("STRANGERVALUE999"));
        no("and not null", third.knew(null));
        eq("the current value is not also listed as spent", "2",
                String.valueOf(third.previousValues().size()));
        SessionCookie reused = third.withValue(clerk.value, null);
        no("a value rotated back into use is no longer listed as spent",
                reused.previousValues().contains(clerk.value));
        yes("while the ones it replaced still are",
                reused.previousValues().containsAll(Set.of(rotated.value, third.value)));

        TokenStore.Entry afterTwo = new TokenStore.Entry(third.identity(), third);
        eq("a request still carrying the original value is brought right up to date",
                third.value, CookieTracker.swapsFor(carried, "app.target.tld",
                        List.of(afterTwo), null).get(clerk.value));
        eq("a rotation is credited through a value held two rotations ago",
                third.identity(), CookieTracker.creditTo(List.of(afterTwo), clerk.value)
                        .identity);

        // Freshness must be antisymmetric, or a re-sighting of a spent value could push
        // the live one out of the store. Wall-clock milliseconds are too coarse for that.
        SessionCookie a = new SessionCookie("h.target.tld", "s", "VALUE-ONE-LONG", "r", null);
        SessionCookie b = a.withValue("VALUE-TWO-LONG", null);
        yes("the later value is fresher", b.fresherThan(a));
        no("and the earlier one is not, even in the same millisecond", a.fresherThan(b));

        // The store treats a cookie session like any other identity.
        TokenStore store = new TokenStore();
        store.observe(clerk, clerk.identity(), "bound by hand");
        store.observe(supervisor, supervisor.identity(), "bound by hand");
        eq("both roles are stored separately", "2", String.valueOf(store.size()));
        store.observe(rotated, clerk.identity(), "Set-Cookie");
        eq("a rotation replaces the value in place", rotated.value,
                store.freshest(clerk.identity()).raw());
        eq("and does not disturb the other role", supervisor.value,
                store.freshest(supervisor.identity()).raw());
        eq("the row is still one session", "2", String.valueOf(store.size()));
        eq("the session keeps its name through rotation", "clerk",
                store.get(clerk.identity()).cookie().owner);
        nul("a cookie session has no claims to show", store.get(clerk.identity()).jwt());
        eq("its kind is reported for the table", "cookie",
                store.get(clerk.identity()).credential.kind());
    }

    private static void eq(String what, String expected, String actual) {
        report(expected.equals(actual), what, "expected <" + Jwt.trim(expected, 70)
                + "> got <" + Jwt.trim(actual, 70) + ">");
    }

    private static void not(String what, String a, String b) {
        report(!a.equals(b), what, "both were <" + Jwt.trim(a, 70) + ">");
    }

    private static void yes(String what, boolean condition) {
        report(condition, what, "expected true");
    }

    private static void no(String what, boolean condition) {
        report(!condition, what, "expected false");
    }

    private static void nul(String what, Object value) {
        report(value == null, what, "expected null, got " + value);
    }

    private static void report(boolean ok, String what, String detail) {
        if (ok) {
            System.out.println("  ok   " + what);
        } else {
            failures++;
            System.out.println("  FAIL " + what + "   (" + detail + ")");
        }
    }
}
