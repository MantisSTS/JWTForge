package forge;

/**
 * Something a request authenticates with, which Forge can recognise, group by session
 * and replace with a newer issue of itself.
 *
 * <p>Two kinds exist, and the difference between them is the whole design:
 *
 * <ul>
 *   <li>a {@link Jwt} <b>describes itself</b>. Decode the payload and the claims say who
 *       it is for, so Forge can group tokens into sessions with no help at all;</li>
 *   <li>a {@link SessionCookie} is <b>opaque</b>. {@code JSESSIONID=9F2A...} says nothing
 *       about whose session it is, so the operator has to say once, and from then on the
 *       session is followed by continuity rather than by content.</li>
 * </ul>
 *
 * <p>Everything downstream (refreshing, role swapping, shadow replay, keepalive) works
 * on this interface and so does not care which it has.
 */
interface Credential {

    /** The value as it appears on the wire, which is what gets substituted. */
    String raw();

    /** "JWT" or "cookie", for the UI and log lines. */
    String kind();

    /** A short human label. */
    String label();

    /** Roles or scopes, where the credential admits to having any. */
    String roles();

    /** Epoch seconds the credential was issued, or null when unknowable. */
    Long issuedAt();

    /** Epoch seconds the credential expires, or null when unknowable. */
    Long expiresAt();

    /** When Forge first saw this exact value, used to order credentials that say nothing. */
    long firstSeenMs();

    default Long secondsLeft() {
        Long exp = expiresAt();
        return exp == null ? null : exp - System.currentTimeMillis() / 1000L;
    }

    default boolean isExpired(long skewSeconds) {
        Long exp = expiresAt();
        return exp != null && exp * 1000L < System.currentTimeMillis() - skewSeconds * 1000L;
    }

    /**
     * Whether this is a later issue of a session than the one in hand. Issue time decides
     * it where both say; failing that expiry, and failing that the order we saw them in.
     *
     * <p>An opaque cookie answers null to both, so it falls through to arrival order,
     * which is the only evidence there is.
     */
    default boolean fresherThan(Credential other) {
        if (other == null) {
            return true;
        }
        if (raw().equals(other.raw())) {
            return false;
        }
        Long iat = issuedAt();
        Long otherIat = other.issuedAt();
        if (iat != null && otherIat != null && !iat.equals(otherIat)) {
            return iat > otherIat;
        }
        Long exp = expiresAt();
        Long otherExp = other.expiresAt();
        if (exp != null && otherExp != null && !exp.equals(otherExp)) {
            return exp > otherExp;
        }
        return firstSeenMs() > other.firstSeenMs();
    }
}
