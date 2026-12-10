package forge;

import burp.api.montoya.http.message.requests.HttpRequest;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/** The freshest token seen for each identity, plus what we know about keeping it alive. */
final class TokenStore {

    static final class Entry {
        final String identity;
        volatile Jwt jwt;
        volatile String source = "";
        volatile long lastSeenMs;
        volatile boolean pinned;

        /** A name the operator gives this identity, used in swap rules and the log. */
        volatile String alias;

        // Keepalive
        volatile boolean keepAlive;
        volatile HttpRequest refreshRequest;
        volatile boolean refreshRequestManual;
        volatile long lastKeepAliveMs;
        volatile int keepAliveFailures;
        volatile String keepAliveStatus = "";

        /**
         * The session under test: requests carrying this identity's token are the ones
         * shadow replay picks up. Leave none marked to test every session.
         */
        volatile boolean testSubject;

        /** Shadow-replay requests a second time as this identity. */
        volatile boolean replayAs;

        final AtomicLong seen = new AtomicLong();
        final AtomicLong swaps = new AtomicLong();
        final AtomicLong refreshes = new AtomicLong();
        final AtomicLong keepAlives = new AtomicLong();

        Entry(String identity, Jwt jwt) {
            this.identity = identity;
            this.jwt = jwt;
        }

        /** What to call this identity in the UI and in log lines. */
        String name() {
            return alias != null && !alias.isBlank() ? alias : jwt.label();
        }

        String refreshRequestSummary() {
            HttpRequest r = refreshRequest;
            if (r == null) {
                return "";
            }
            return r.method() + " " + Jwt.trim(r.pathWithoutQuery(), 44)
                    + (refreshRequestManual ? " (set by hand)" : "");
        }
    }

    private final Map<String, Entry> byIdentity = new ConcurrentHashMap<>();
    private volatile Runnable onChange = () -> { };

    void onChange(Runnable r) {
        this.onChange = r;
    }

    /**
     * Records a sighting. Returns true when this token became the identity's newest,
     * which is what the UI reports as a refresh.
     */
    boolean observe(Jwt jwt, String identity, String source) {
        boolean[] replaced = {false};
        Entry e = byIdentity.computeIfAbsent(identity, k -> {
            replaced[0] = true;
            Entry fresh = new Entry(k, jwt);
            fresh.source = source;
            return fresh;
        });
        e.seen.incrementAndGet();
        e.lastSeenMs = System.currentTimeMillis();
        if (!replaced[0]) {
            synchronized (e) {
                if (jwt.fresherThan(e.jwt)) {
                    e.jwt = jwt;
                    e.source = source;
                    e.refreshes.incrementAndGet();
                    replaced[0] = true;
                }
            }
        }
        onChange.run();
        return replaced[0];
    }

    /**
     * Remembers the request whose response produced a newer token: replaying it is how
     * the session gets kept alive. A request the operator chose by hand is never
     * overwritten by one detected automatically.
     */
    void noteRefreshRequest(String identity, HttpRequest request, boolean manual) {
        Entry e = byIdentity.get(identity);
        if (e == null || request == null) {
            return;
        }
        if (e.refreshRequestManual && !manual) {
            return;
        }
        e.refreshRequest = request.copyToTempFile();
        e.refreshRequestManual = manual;
        if (manual) {
            e.keepAliveFailures = 0;
        }
        onChange.run();
    }

    /** The newest token for an identity, when it beats the one in hand. */
    Jwt fresherThan(String identity, Jwt current) {
        Entry e = byIdentity.get(identity);
        if (e == null || e.pinned) {
            return null;
        }
        Jwt best = e.jwt;
        return best != null && best.fresherThan(current) ? best : null;
    }

    /** The newest token for an identity, whatever is in hand. Used by swap rules. */
    Jwt freshest(String identity) {
        Entry e = byIdentity.get(identity);
        return e == null ? null : e.jwt;
    }

    String name(String identity) {
        Entry e = byIdentity.get(identity);
        return e == null ? "(unknown identity)" : e.name();
    }

    void countSwap(String identity) {
        Entry e = byIdentity.get(identity);
        if (e != null) {
            e.swaps.incrementAndGet();
        }
    }

    List<Entry> entries() {
        List<Entry> out = new ArrayList<>(byIdentity.values());
        out.sort((a, b) -> Long.compare(b.lastSeenMs, a.lastSeenMs));
        return out;
    }

    /** Identities ticked to be replayed as: the attacker side of the comparison. */
    List<Entry> replayTargets() {
        List<Entry> out = new ArrayList<>();
        for (Entry e : byIdentity.values()) {
            if (e.replayAs && e.jwt != null) {
                out.add(e);
            }
        }
        return out;
    }

    /** Identities ticked as the session under test. Empty means "any session". */
    List<Entry> subjects() {
        List<Entry> out = new ArrayList<>();
        for (Entry e : byIdentity.values()) {
            if (e.testSubject && e.jwt != null) {
                out.add(e);
            }
        }
        return out;
    }

    boolean hasSubjects() {
        for (Entry e : byIdentity.values()) {
            if (e.testSubject) {
                return true;
            }
        }
        return false;
    }

    Entry get(String identity) {
        return byIdentity.get(identity);
    }

    void forget(String identity) {
        byIdentity.remove(identity);
        onChange.run();
    }

    void clear() {
        byIdentity.clear();
        onChange.run();
    }

    int size() {
        return byIdentity.size();
    }
}
