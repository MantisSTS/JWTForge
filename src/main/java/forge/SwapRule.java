package forge;

/**
 * "When a request carries identity A, send it as identity B instead."
 *
 * <p>This is the one place the extension deliberately crosses identities, so a rule is
 * always explicit, never inferred, and off until switched on.
 */
final class SwapRule {

    /** The identity whose tokens get replaced, or null for "any identity". */
    volatile String from;
    /** The identity whose freshest token is sent instead. Never null in an active rule. */
    volatile String to;
    volatile boolean enabled = true;
    volatile long used;

    SwapRule(String from, String to) {
        this.from = from;
        this.to = to;
    }

    boolean matches(String identity) {
        return enabled && to != null && !to.equals(identity)
                && (from == null || from.equals(identity));
    }

    /** Rules naming a specific source are considered before catch-all rules. */
    boolean isCatchAll() {
        return from == null;
    }
}
