package forge;

import java.time.ZonedDateTime;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;

/**
 * An opaque session cookie being followed as a session.
 *
 * <p>Nothing in {@code JSESSIONID=9F2A41...} says whose session it is, so identity cannot
 * be read off the value the way it can off a JWT's claims. Instead:
 *
 * <ul>
 *   <li>the <b>identity</b> is the host, the cookie name and a label the operator gives
 *       it once, so it is stable across every value the session ever holds;</li>
 *   <li>the <b>value</b> is the credential, replaced whenever the server issues a new one
 *       for that session;</li>
 *   <li><b>expiry</b> comes from the {@code Set-Cookie} that delivered it, when it said.
 *       A session cookie says nothing, and an idle timeout is invisible from outside, so
 *       keepalive for one of these runs on a fixed interval instead of a countdown.</li>
 * </ul>
 */
final class SessionCookie implements Credential {

    /**
     * Arrival order. Wall-clock milliseconds are not enough: two values minted in the
     * same millisecond would each consider itself the fresher, and a re-sighting of a
     * spent value could then push the live one out of the store.
     */
    private static final java.util.concurrent.atomic.AtomicLong SEQUENCE =
            new java.util.concurrent.atomic.AtomicLong();

    /** How many spent values to remember, so a stale request is still recognised. */
    private static final int HISTORY = 32;

    final String host;
    final String name;
    final String value;
    /** The label the operator gave this session: part of its identity, not decoration. */
    final String owner;
    /** From Set-Cookie's Max-Age or Expires, null for a session cookie. */
    final Long expires;
    private final long firstSeenMs;

    /**
     * Values the operator says belong to this user, so that leak detection still works
     * for a session whose credential carries no claims to go on.
     */
    private final Set<String> markers = new LinkedHashSet<>();

    /**
     * Values this session used to hold. A request captured before a rotation still carries
     * one of these, and recognising it is what lets Forge refresh it rather than mistake
     * it for a stranger's cookie and leave it to fail.
     */
    private final Set<String> previous = new LinkedHashSet<>();

    private final long sequence = SEQUENCE.incrementAndGet();

    SessionCookie(String host, String name, String value, String owner, Long expires) {
        this.host = host == null ? "" : host.toLowerCase(Locale.ROOT);
        this.name = name;
        this.value = value;
        this.owner = owner == null || owner.isBlank() ? "unnamed" : owner.trim();
        this.expires = expires;
        this.firstSeenMs = System.currentTimeMillis();
    }

    /** The same session holding a new value, remembering the one it replaces. */
    SessionCookie withValue(String newValue, Long newExpires) {
        SessionCookie next = new SessionCookie(host, name, newValue, owner,
                newExpires != null ? newExpires : expires);
        next.markers.addAll(markers);
        next.previous.addAll(previous);
        next.previous.add(value);
        next.previous.remove(newValue);
        while (next.previous.size() > HISTORY) {
            java.util.Iterator<String> oldest = next.previous.iterator();
            oldest.next();
            oldest.remove();
        }
        return next;
    }

    /** Whether a value on the wire is this session's, now or earlier. */
    boolean knew(String candidate) {
        return candidate != null && (candidate.equals(value) || previous.contains(candidate));
    }

    /** The spent values still remembered, newest last. */
    Set<String> previousValues() {
        return new LinkedHashSet<>(previous);
    }

    static Long expiryOf(ZonedDateTime expires) {
        return expires == null ? null : expires.toEpochSecond();
    }

    /**
     * The identity fingerprint: who, where and which cookie. Deliberately not the value,
     * which changes on every rotation, and deliberately including the operator's label,
     * which is the only thing that distinguishes two roles logged into the same host.
     */
    String identity() {
        return "cookie|" + host + "|" + name + "|" + owner.toLowerCase(Locale.ROOT);
    }

    /** The cookie as it appears in a Cookie header. */
    String pair() {
        return name + "=" + value;
    }

    void addMarkers(Set<String> values) {
        for (String v : values) {
            if (v != null && !v.isBlank()) {
                markers.add(v.trim());
            }
        }
    }

    void clearMarkers() {
        markers.clear();
    }

    Set<String> markers() {
        return new LinkedHashSet<>(markers);
    }

    @Override
    public String raw() {
        return value;
    }

    @Override
    public String kind() {
        return "cookie";
    }

    @Override
    public String label() {
        return owner + "  (" + name + " on " + host + ")";
    }

    @Override
    public String roles() {
        return "";
    }

    /** An opaque value admits nothing about when it was minted. */
    @Override
    public Long issuedAt() {
        return null;
    }

    @Override
    public Long expiresAt() {
        return expires;
    }

    @Override
    public long firstSeenMs() {
        return firstSeenMs;
    }

    /**
     * For an opaque value, arrival order is the only evidence of which issue is newer,
     * so a value the server has just set always wins. The inherited rule would consult
     * the expiry first, and a rotation that shortens the expiry would then be refused.
     */
    @Override
    public boolean fresherThan(Credential other) {
        if (other == null) {
            return true;
        }
        if (raw().equals(other.raw())) {
            return false;
        }
        if (other instanceof SessionCookie earlier) {
            return sequence > earlier.sequence;
        }
        return firstSeenMs > other.firstSeenMs();
    }
}
