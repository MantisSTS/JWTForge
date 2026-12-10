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
        /** The freshest credential for this session: a JWT or an opaque session cookie. */
        volatile Credential credential;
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

        Entry(String identity, Credential credential) {
            this.identity = identity;
            this.credential = credential;
        }

        /** The credential's claims, when it has any. Null for an opaque session cookie. */
        Jwt jwt() {
            Credential c = credential;
            return c instanceof Jwt j ? j : null;
        }

        /** The cookie this session is followed by, or null when it is a JWT session. */
        SessionCookie cookie() {
            Credential c = credential;
            return c instanceof SessionCookie sc ? sc : null;
        }

        /** What to call this identity in the UI and in log lines. */
        String name() {
            return alias != null && !alias.isBlank() ? alias : credential.label();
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

    /**
     * Old identity fingerprint to the one that replaced it. A re-issued token sometimes
     * carries a claim the previous one did not (amr and acr commonly drop once a login
     * is no longer fresh), which changes the fingerprint even though it is the same
     * session. Following these keeps a request holding the older token refreshable.
     */
    private final Map<String, String> replacedBy = new ConcurrentHashMap<>();
    private volatile Runnable onChange = () -> { };

    void onChange(Runnable r) {
        this.onChange = r;
    }

    /** Follows any chain of re-issues to the identity that is current. */
    String resolve(String identity) {
        String current = identity;
        for (int hop = 0; hop < 8; hop++) {
            String next = replacedBy.get(current);
            if (next == null || next.equals(current)) {
                return current;
            }
            current = next;
        }
        return current;
    }

    /**
     * Records a sighting. Returns true when this token became the identity's newest,
     * which is what the UI reports as a refresh.
     */
    boolean observe(Credential credential, String rawIdentity, String source) {
        String identity = resolve(rawIdentity);
        boolean[] replaced = {false};
        Entry e = byIdentity.computeIfAbsent(identity, k -> {
            replaced[0] = true;
            Entry fresh = new Entry(k, credential);
            fresh.source = source;
            return fresh;
        });
        e.seen.incrementAndGet();
        e.lastSeenMs = System.currentTimeMillis();
        if (!replaced[0]) {
            synchronized (e) {
                if (credential.fresherThan(e.credential)) {
                    e.credential = credential;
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
        Entry e = byIdentity.get(resolve(identity));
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
    Credential fresherThan(String identity, Credential current) {
        Entry e = byIdentity.get(resolve(identity));
        if (e == null || e.pinned) {
            return null;
        }
        Credential best = e.credential;
        return best != null && best.fresherThan(current) ? best : null;
    }

    /** The newest token for an identity, whatever is in hand. Used by swap rules. */
    Credential freshest(String identity) {
        Entry e = byIdentity.get(resolve(identity));
        return e == null ? null : e.credential;
    }

    String name(String identity) {
        Entry e = byIdentity.get(resolve(identity));
        return e == null ? "(unknown identity)" : e.name();
    }

    void countSwap(String identity) {
        Entry e = byIdentity.get(resolve(identity));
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
            if (e.replayAs && e.credential != null) {
                out.add(e);
            }
        }
        return out;
    }

    /** Identities ticked as the session under test. Empty means "any session". */
    List<Entry> subjects() {
        List<Entry> out = new ArrayList<>();
        for (Entry e : byIdentity.values()) {
            if (e.testSubject && e.credential != null) {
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
        return byIdentity.get(resolve(identity));
    }

    /**
     * Moves everything the operator set up on one identity across to the re-issue that
     * replaced it, and leaves a redirect behind so a request still holding the older
     * token resolves here. Returns the entry now carrying the session.
     *
     * <p>Only the keeper calls this, and only when the new token names the same subject
     * and is the same kind of token, so an id_token never takes an access token's place.
     */
    Entry adopt(String oldIdentity, String newIdentity) {
        Entry from = byIdentity.get(oldIdentity);
        Entry to = byIdentity.get(newIdentity);
        if (from == null || to == null || from == to) {
            return to;
        }
        synchronized (to) {
            if (to.alias == null || to.alias.isBlank()) {
                to.alias = from.alias;
            }
            if (to.refreshRequest == null || (from.refreshRequestManual && !to.refreshRequestManual)) {
                to.refreshRequest = from.refreshRequest;
                to.refreshRequestManual = from.refreshRequestManual;
            }
            to.keepAlive = from.keepAlive;
            to.keepAliveFailures = 0;
            to.lastKeepAliveMs = from.lastKeepAliveMs;
            to.pinned = from.pinned;
            to.testSubject = from.testSubject;
            to.replayAs = from.replayAs;
            to.seen.addAndGet(from.seen.get());
            to.swaps.addAndGet(from.swaps.get());
            to.refreshes.addAndGet(from.refreshes.get());
            to.keepAlives.addAndGet(from.keepAlives.get());
        }
        replacedBy.put(oldIdentity, newIdentity);
        byIdentity.remove(oldIdentity);
        onChange.run();
        return to;
    }

    void forget(String identity) {
        String resolved = resolve(identity);
        byIdentity.remove(resolved);
        replacedBy.entrySet().removeIf(e -> e.getValue().equals(resolved)
                || e.getKey().equals(resolved));
        onChange.run();
    }

    void clear() {
        byIdentity.clear();
        replacedBy.clear();
        onChange.run();
    }

    int size() {
        return byIdentity.size();
    }
}
