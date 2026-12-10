package forge;

import java.util.HashSet;
import java.util.Set;

/** How alike two response bodies are, between 0 and 1. */
final class Similarity {

    private static final int MAX_COMPARED = 512 * 1024;

    private Similarity() {
    }

    /**
     * Jaccard overlap of the word sets in two bodies. Insensitive to reordering and to
     * the odd timestamp or nonce, which is what makes it usable on real pages. It is
     * generous with templated pages, so a high score alone is never treated as proof.
     */
    static double of(String a, String b) {
        if (a == null || b == null) {
            return 0;
        }
        if (a.equals(b)) {
            return 1;
        }
        Set<String> left = words(a);
        Set<String> right = words(b);
        if (left.isEmpty() && right.isEmpty()) {
            return 1;
        }
        if (left.isEmpty() || right.isEmpty()) {
            return 0;
        }
        int shared = 0;
        for (String w : left) {
            if (right.contains(w)) {
                shared++;
            }
        }
        int union = left.size() + right.size() - shared;
        return union == 0 ? 1 : shared / (double) union;
    }

    private static Set<String> words(String text) {
        String source = text.length() > MAX_COMPARED ? text.substring(0, MAX_COMPARED) : text;
        Set<String> out = new HashSet<>();
        StringBuilder current = new StringBuilder();
        for (int i = 0; i < source.length(); i++) {
            char c = Character.toLowerCase(source.charAt(i));
            if (Character.isLetterOrDigit(c)) {
                current.append(c);
            } else if (current.length() > 0) {
                out.add(current.toString());
                current.setLength(0);
            }
        }
        if (current.length() > 0) {
            out.add(current.toString());
        }
        return out;
    }
}
