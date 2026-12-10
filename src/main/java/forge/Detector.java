package forge;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Decides what a pair (or triple) of responses says about access control.
 *
 * <p>Evidence is weighed in order of how much it proves. Whether the subject's own
 * identifiers came back in the attacker's response outranks everything else, because it
 * is the only signal that distinguishes "the server handed over someone else's data" from
 * "two users see the same page template".
 */
final class Detector {

    enum Verdict {
        LEAK("LEAK - other role received the subject's data"),
        SAME("SAME - check access control"),
        NEAR("near-identical - check"),
        PUBLIC("no credentials needed"),
        SAME_STATUS("same status, different body"),
        SCOPED("scoped to the other role"),
        ENFORCED("enforced"),
        DIFFERENT("different"),
        ORIGINAL_FAILED("original failed"),
        ERROR("replay failed");

        final String text;

        Verdict(String text) {
            this.text = text;
        }

        /** True for the verdicts worth an operator's attention. */
        boolean flagged() {
            return this == LEAK || this == SAME || this == NEAR || this == PUBLIC;
        }
    }

    /** One observed response, reduced to what the comparison needs. */
    static final class Sample {
        final short status;
        final int length;
        final String body;

        Sample(short status, int length, String body) {
            this.status = status;
            this.length = length;
            this.body = body == null ? "" : body;
        }
    }

    static final class Assessment {
        final Verdict verdict;
        final double similarity;
        final List<String> reasons;
        final Set<String> leaked;

        Assessment(Verdict verdict, double similarity, List<String> reasons, Set<String> leaked) {
            this.verdict = verdict;
            this.similarity = similarity;
            this.reasons = reasons;
            this.leaked = leaked;
        }

        String detail() {
            return String.join("\n", reasons);
        }
    }

    private final Config config;

    Detector(Config config) {
        this.config = config;
    }

    /**
     * @param original  the response the subject's own token got
     * @param replay    the response the attacker's token got for the same request
     * @param unauth    the same request with no credentials at all, or null if not probed
     * @param subjectMarkers values that identify the subject and not the attacker
     * @param attackerMarkers values that identify the attacker and not the subject
     */
    Assessment judge(Sample original, Sample replay, Sample unauth,
                     Set<String> subjectMarkers, Set<String> attackerMarkers) {
        List<String> reasons = new ArrayList<>();

        if (replay == null) {
            reasons.add("no response to the replayed request");
            return new Assessment(Verdict.ERROR, 0, reasons, Set.of());
        }
        reasons.add("subject got " + original.status + " (" + original.length + " bytes); "
                + "other role got " + replay.status + " (" + replay.length + " bytes)"
                + (unauth == null ? "" : "; with no credentials " + unauth.status
                        + " (" + unauth.length + " bytes)"));

        if (original.status == 0) {
            reasons.add("no response was recorded for the subject's own request, so there is "
                    + "nothing to compare against - read the replayed response on its own");
            return new Assessment(Verdict.ORIGINAL_FAILED, 0, reasons, Set.of());
        }
        if (original.status >= 400) {
            reasons.add("the subject's own request was not successful, so there is nothing to "
                    + "compare against");
            return new Assessment(Verdict.ORIGINAL_FAILED, 0, reasons, Set.of());
        }

        double similarity = Similarity.of(original.body, replay.body);
        reasons.add("body similarity to the subject's response: "
                + Math.round(similarity * 100) + "%");

        Set<String> leaked = Markers.foundIn(replay.body, subjectMarkers);
        Set<String> own = Markers.foundIn(replay.body, attackerMarkers);
        String enforcement = enforcementSignal(replay);

        if (!leaked.isEmpty()) {
            reasons.add("the other role's response contains the subject's own identifiers: "
                    + String.join(", ", trimAll(leaked)));
            Set<String> alsoOriginal = Markers.foundIn(original.body, leaked);
            if (!alsoOriginal.isEmpty()) {
                reasons.add("those same values appear in the subject's response, so this is the "
                        + "subject's record being served to the other role");
            }
            if (enforcement != null) {
                reasons.add("note: the response also looks like a denial (" + enforcement
                        + "), so read it before reporting - a denial message may simply name "
                        + "the record it refused");
            }
            return new Assessment(Verdict.LEAK, similarity, reasons, leaked);
        }

        if (config.enforcedStatuses().contains((int) replay.status)) {
            reasons.add("the other role was refused with status " + replay.status);
            return new Assessment(Verdict.ENFORCED, similarity, reasons, leaked);
        }
        if (enforcement != null) {
            reasons.add("the other role's response reads as a denial (" + enforcement + ")");
            return new Assessment(Verdict.ENFORCED, similarity, reasons, leaked);
        }

        if (unauth != null && unauth.status < 400) {
            double unauthSimilarity = Similarity.of(original.body, unauth.body);
            reasons.add("with no credentials at all the similarity is "
                    + Math.round(unauthSimilarity * 100) + "%");
            if (unauthSimilarity >= config.sameThreshold) {
                reasons.add("the same response comes back with no token, so this endpoint is not "
                        + "authenticated at all - the replay comparison proves nothing here, but "
                        + "the missing authentication may be the finding");
                return new Assessment(Verdict.PUBLIC, similarity, reasons, leaked);
            }
        }

        if (replay.status != original.status) {
            reasons.add("the status changed, so the other role did not get the same answer");
            return new Assessment(Verdict.DIFFERENT, similarity, reasons, leaked);
        }

        if (!own.isEmpty()) {
            reasons.add("the response carries the other role's own identifiers ("
                    + String.join(", ", trimAll(own)) + ") and none of the subject's, which is "
                    + "what correctly scoped data looks like");
            return new Assessment(Verdict.SCOPED, similarity, reasons, leaked);
        }

        if (original.body.length() < 32 && replay.body.length() < 32) {
            reasons.add("both responses are effectively empty, so there is nothing to compare");
            return new Assessment(Verdict.SAME_STATUS, similarity, reasons, leaked);
        }

        if (similarity >= config.sameThreshold) {
            reasons.add("same status and an all but identical body: the other role appears to "
                    + "get the same data");
            if (subjectMarkers.isEmpty()) {
                reasons.add("the subject's token carries no claim that would identify it in a "
                        + "page, so a leak could not be confirmed from content - compare by eye");
            }
            return new Assessment(Verdict.SAME, similarity, reasons, leaked);
        }
        if (similarity >= config.nearThreshold) {
            reasons.add("same status and a mostly identical body");
            return new Assessment(Verdict.NEAR, similarity, reasons, leaked);
        }
        reasons.add("same status but a substantially different body, which usually means the "
                + "other role was served its own data or an error page");
        return new Assessment(Verdict.SAME_STATUS, similarity, reasons, leaked);
    }

    /**
     * Whether some text reads as a refusal: a login page, a session-expired notice, an
     * access-denied message. Shares the configured patterns with verdict detection, so
     * tuning them tunes both.
     */
    boolean looksLikeDenial(String text) {
        if (text == null || text.isEmpty()) {
            return false;
        }
        for (Pattern pattern : config.enforcementPatterns()) {
            if (pattern.matcher(text).find()) {
                return true;
            }
        }
        return false;
    }

    /** The first enforcement pattern the response matches, or null. */
    private String enforcementSignal(Sample replay) {
        for (Pattern pattern : config.enforcementPatterns()) {
            Matcher m = pattern.matcher(replay.body);
            if (m.find()) {
                return "/" + pattern.pattern() + "/ matched \"" + Jwt.trim(m.group(), 40) + "\"";
            }
        }
        return null;
    }

    private static Set<String> trimAll(Set<String> values) {
        Set<String> out = new LinkedHashSet<>();
        for (String v : values) {
            out.add(Jwt.trim(v, 48));
        }
        return out;
    }
}
