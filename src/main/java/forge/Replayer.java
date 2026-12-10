package forge;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Sends a second copy of a request as another identity, optionally a third with no
 * credentials at all, and hands the responses to {@link Detector}.
 *
 * <p>The original request is never altered, so this costs nothing but extra traffic.
 */
final class Replayer {

    private static final int MAX_BODY_COMPARED = 512 * 1024;

    static final class Row {
        final long time = System.currentTimeMillis();
        final String method;
        final String path;
        final String subject;
        final String as;
        final short originalStatus;
        final int originalLength;
        final short replayStatus;
        final int replayLength;
        final Short unauthStatus;
        final double similarity;
        final Detector.Verdict verdict;
        final String detail;
        final Set<String> leaked;
        final HttpRequestResponse originalPair;
        final HttpRequestResponse replayed;
        final HttpRequestResponse unauthenticated;

        Row(String method, String path, String subject, String as, Detector.Sample original,
            Detector.Sample replay, Detector.Sample unauth, Detector.Assessment assessment,
            HttpRequestResponse originalPair, HttpRequestResponse replayed,
            HttpRequestResponse unauthenticated) {
            this.method = method;
            this.path = path;
            this.subject = subject;
            this.as = as;
            this.originalStatus = original.status;
            this.originalLength = original.length;
            this.replayStatus = replay == null ? 0 : replay.status;
            this.replayLength = replay == null ? 0 : replay.length;
            this.unauthStatus = unauth == null ? null : unauth.status;
            this.similarity = assessment.similarity;
            this.verdict = assessment.verdict;
            this.detail = assessment.detail();
            this.leaked = assessment.leaked;
            this.originalPair = originalPair;
            this.replayed = replayed;
            this.unauthenticated = unauthenticated;
        }
    }

    private static final class Job {
        final HttpRequest request;
        final Detector.Sample original;
        final HttpRequestResponse originalPair;
        final TokenStore.Entry subject;
        final TokenStore.Entry attacker;
        final boolean manual;

        Job(HttpRequest request, Detector.Sample original, HttpRequestResponse originalPair,
            TokenStore.Entry subject, TokenStore.Entry attacker, boolean manual) {
            this.request = request;
            this.original = original;
            this.originalPair = originalPair;
            this.subject = subject;
            this.attacker = attacker;
            this.manual = manual;
        }
    }

    private final MontoyaApi api;
    private final Config config;
    private final TokenStore store;
    private final CookieTracker cookies;
    private final ForgeTab tab;
    private final Detector detector;

    private final BlockingQueue<Job> queue = new ArrayBlockingQueue<>(400);
    private final Set<String> alreadyTried = ConcurrentHashMap.newKeySet();
    private final List<Row> rows = new ArrayList<>();
    private final AtomicLong dropped = new AtomicLong();
    private volatile Thread worker;
    private volatile boolean running;
    private volatile Runnable onChange = () -> { };

    Replayer(MontoyaApi api, Config config, TokenStore store, CookieTracker cookies,
            ForgeTab tab) {
        this.api = api;
        this.config = config;
        this.store = store;
        this.cookies = cookies;
        this.tab = tab;
        this.detector = new Detector(config);
    }

    void onChange(Runnable r) {
        this.onChange = r;
    }

    void start() {
        running = true;
        worker = new Thread(this::loop, "jwt-forge-replayer");
        worker.setDaemon(true);
        worker.start();
    }

    void stop() {
        running = false;
        if (worker != null) {
            worker.interrupt();
        }
    }

    int queued() {
        return queue.size();
    }

    long droppedCount() {
        return dropped.get();
    }

    List<Row> rows() {
        synchronized (rows) {
            return new ArrayList<>(rows);
        }
    }

    void clearRows() {
        synchronized (rows) {
            rows.clear();
        }
        onChange.run();
    }

    /** Forgets which requests have been replayed, so the next sighting is retried. */
    void clearSeen() {
        alreadyTried.clear();
    }

    /** Considers a piece of observed traffic for replay. Called on Burp's HTTP threads. */
    void consider(HttpResponseReceived response) {
        if (!config.replayEnabled) {
            return;
        }
        ToolType tool = response.toolSource().toolType();
        if (tool == ToolType.EXTENSIONS || !config.replaysFrom(tool)) {
            return;
        }
        List<TokenStore.Entry> attackers = store.replayTargets();
        if (attackers.isEmpty()) {
            return;
        }
        HttpRequest request = response.initiatingRequest();
        if (request == null || !config.replayAllows(request.method())) {
            return;
        }
        if (config.onlyInScope && !api.scope().isInScope(request.url())) {
            return;
        }

        TokenStore.Entry subject = subjectOf(request);
        if (store.hasSubjects() && (subject == null || !subject.testSubject)) {
            return; // this request does not belong to the session under test
        }

        Detector.Sample original = new Detector.Sample(response.statusCode(),
                response.body().length(), truncate(response.bodyToString()));
        HttpRequestResponse originalPair = null;

        for (TokenStore.Entry attacker : attackers) {
            if (subject != null && attacker.identity.equals(subject.identity)) {
                continue;
            }
            if (!Freshen.wouldChange(request, attacker.identity, cookies,
                    config.volatileClaims())) {
                continue; // the request already is this identity's own
            }
            String signature = signature(request, attacker.identity,
                    subject == null ? "" : subject.identity);
            if (config.replayDedupe && !alreadyTried.add(signature)) {
                continue;
            }
            if (originalPair == null) {
                // Only worth keeping once we know something will be replayed: this runs on
                // every observed response.
                originalPair = HttpRequestResponse.httpRequestResponse(request, response)
                        .copyToTempFile();
            }
            submit(new Job(request.copyToTempFile(), original, originalPair, subject, attacker,
                    false));
        }
    }

    /** An explicit "replay as" from the context menu: no filters, no de-duplication. */
    void replayNow(HttpRequestResponse selected, TokenStore.Entry attacker) {
        if (selected == null || selected.request() == null) {
            return;
        }
        Detector.Sample original = new Detector.Sample(
                selected.hasResponse() ? selected.response().statusCode() : (short) 0,
                selected.hasResponse() ? selected.response().body().length() : 0,
                selected.hasResponse() ? truncate(selected.response().bodyToString()) : "");
        submit(new Job(selected.request().copyToTempFile(), original,
                selected.copyToTempFile(), subjectOf(selected.request()), attacker, true));
    }

    /**
     * The identity whose token the request carries. A session ticked as the subject under
     * test wins, so a request holding several tokens is attributed to the one being tested.
     */
    private TokenStore.Entry subjectOf(HttpRequest request) {
        TokenStore.Entry fallback = null;
        // A tracked session cookie identifies the session as well as a token does, and
        // takes precedence when the operator has marked it as the one under test.
        for (String identity : cookies.inRequest(request).values()) {
            TokenStore.Entry entry = store.get(identity);
            if (entry == null) {
                continue;
            }
            if (entry.testSubject) {
                return entry;
            }
            if (fallback == null) {
                fallback = entry;
            }
        }
        for (String raw : Jwt.scan(Rewriter.harvestable(request))) {
            Jwt jwt = Jwt.parse(raw);
            if (jwt == null) {
                continue;
            }
            TokenStore.Entry entry = store.get(jwt.identity(config.volatileClaims()));
            if (entry == null) {
                continue;
            }
            if (entry.testSubject) {
                return entry;
            }
            if (fallback == null) {
                fallback = entry;
            }
        }
        return fallback;
    }

    private void submit(Job job) {
        if (!queue.offer(job)) {
            long n = dropped.incrementAndGet();
            if (n == 1 || n % 50 == 0) {
                tab.log("replay queue full, dropped " + n + " request(s) - the queue drains at "
                        + "one request at a time by design");
            }
        }
    }

    private void loop() {
        while (running) {
            Job job;
            try {
                job = queue.poll(500, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                return;
            }
            if (job == null) {
                continue;
            }
            try {
                run(job);
            } catch (Throwable t) {
                api.logging().logToError("JWT Forge replay: " + t);
                Detector.Assessment failed = new Detector.Assessment(Detector.Verdict.ERROR, 0,
                        List.of(String.valueOf(t)), Set.of());
                add(new Row(job.request.method(), job.request.pathWithoutQuery(),
                        name(job.subject), job.attacker.name(), job.original, null, null,
                        failed, job.originalPair, null, null));
            }
        }
    }

    private void run(Job job) {
        HttpRequest replayRequest = Freshen
                .sentAs(job.request, job.attacker, cookies, config.volatileClaims())
                .withAddedHeader(Config.BYPASS_HEADER, "off");
        HttpRequestResponse replayed = send(replayRequest);
        Detector.Sample replay = sample(replayed);

        HttpRequestResponse unauthenticated = null;
        Detector.Sample unauth = null;
        if (config.probeUnauthenticated) {
            HttpRequest stripped = Strip.credentials(job.request, cookies);
            if (stripped != null) {
                unauthenticated = send(stripped.withAddedHeader(Config.BYPASS_HEADER, "off"));
                unauth = sample(unauthenticated);
            }
        }

        Set<String> subjectMarkers = job.subject == null ? Set.of()
                : Markers.distinctive(job.subject.credential, job.attacker.credential);
        Set<String> attackerMarkers = job.subject == null
                ? Markers.of(job.attacker.credential)
                : Markers.distinctive(job.attacker.credential, job.subject.credential);

        Detector.Assessment assessment = detector.judge(job.original, replay, unauth,
                subjectMarkers, attackerMarkers);

        add(new Row(job.request.method(), job.request.pathWithoutQuery(), name(job.subject),
                job.attacker.name(), job.original, replay, unauth, assessment, job.originalPair,
                replayed == null ? null : replayed.copyToTempFile(),
                unauthenticated == null ? null : unauthenticated.copyToTempFile()));

        if (assessment.verdict.flagged() || job.manual) {
            tab.log(assessment.verdict.name() + ": " + job.request.method() + " "
                    + Jwt.trim(job.request.pathWithoutQuery(), 60) + "  as " + job.attacker.name()
                    + "  (" + assessment.verdict.text + ")");
        }
    }

    private HttpRequestResponse send(HttpRequest request) {
        return api.http().sendRequest(request,
                RequestOptions.requestOptions().withResponseTimeout(20000));
    }

    private static Detector.Sample sample(HttpRequestResponse result) {
        if (result == null || !result.hasResponse()) {
            return null;
        }
        return new Detector.Sample(result.response().statusCode(),
                result.response().body().length(), truncate(result.response().bodyToString()));
    }

    private static String name(TokenStore.Entry entry) {
        return entry == null ? "(unknown session)" : entry.name();
    }

    private static String truncate(String body) {
        if (body == null) {
            return "";
        }
        return body.length() <= MAX_BODY_COMPARED ? body : body.substring(0, MAX_BODY_COMPARED);
    }

    private void add(Row row) {
        synchronized (rows) {
            rows.add(row);
            while (rows.size() > Math.max(50, config.replayMaxRows)) {
                rows.remove(0);
            }
        }
        onChange.run();
    }

    /**
     * Identifies a request for de-duplication by shape rather than by value, so a list
     * endpoint called with a hundred different ids is replayed once per id but a polled
     * endpoint is not replayed forever.
     */
    private static String signature(HttpRequest request, String attacker, String subject) {
        Set<String> names = new TreeSet<>();
        for (ParsedHttpParameter p : request.parameters()) {
            names.add(p.type() + ":" + p.name() + "=" + Jwt.trim(p.value(), 24));
        }
        return request.method() + " " + request.pathWithoutQuery() + " " + names
                + " " + attacker + " " + subject;
    }
}
