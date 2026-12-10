package forge;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Minimal, dependency-free JSON reader. Enough for JWT headers and payloads.
 * Values become String, Double, Boolean, null, List<Object> or Map<String,Object>.
 */
final class Json {

    private final String s;
    private int i;

    private Json(String s) {
        this.s = s;
    }

    /** Parses a JSON object, or returns null if the text is not a JSON object. */
    @SuppressWarnings("unchecked")
    static Map<String, Object> object(String text) {
        if (text == null) {
            return null;
        }
        try {
            Json p = new Json(text);
            p.ws();
            Object v = p.value();
            p.ws();
            if (p.i != p.s.length() || !(v instanceof Map)) {
                return null;
            }
            return (Map<String, Object>) v;
        } catch (RuntimeException e) {
            return null;
        }
    }

    /**
     * Renders a value so that two equal structures always give the same string,
     * regardless of key order in the original document.
     */
    static String canonical(Object v) {
        StringBuilder sb = new StringBuilder();
        canonical(v, sb);
        return sb.toString();
    }

    @SuppressWarnings("unchecked")
    private static void canonical(Object v, StringBuilder sb) {
        if (v == null) {
            sb.append("null");
        } else if (v instanceof Map) {
            Map<String, Object> sorted = new TreeMap<>((Map<String, Object>) v);
            sb.append('{');
            boolean first = true;
            for (Map.Entry<String, Object> e : sorted.entrySet()) {
                if (!first) {
                    sb.append(',');
                }
                first = false;
                sb.append(e.getKey()).append(':');
                canonical(e.getValue(), sb);
            }
            sb.append('}');
        } else if (v instanceof List) {
            // Arrays of roles/scopes often come back in a different order per token,
            // so sort them: it is the membership that identifies the principal.
            List<String> parts = new ArrayList<>();
            for (Object o : (List<Object>) v) {
                parts.add(canonical(o));
            }
            parts.sort(null);
            sb.append('[').append(String.join(",", parts)).append(']');
        } else if (v instanceof Double) {
            double d = (Double) v;
            if (d == Math.rint(d) && !Double.isInfinite(d)) {
                sb.append((long) d);
            } else {
                sb.append(d);
            }
        } else {
            sb.append(v);
        }
    }

    /** Reads a numeric claim (seconds since epoch), or null. */
    static Long epoch(Map<String, Object> claims, String name) {
        Object v = claims == null ? null : claims.get(name);
        if (v instanceof Double) {
            return (long) (double) (Double) v;
        }
        if (v instanceof String) {
            try {
                return Long.parseLong(((String) v).trim());
            } catch (NumberFormatException ignored) {
                return null;
            }
        }
        return null;
    }

    static String text(Map<String, Object> claims, String name) {
        Object v = claims == null ? null : claims.get(name);
        return v == null ? null : canonical(v);
    }

    private Object value() {
        ws();
        if (i >= s.length()) {
            throw new IllegalStateException("eof");
        }
        char c = s.charAt(i);
        switch (c) {
            case '{':
                return obj();
            case '[':
                return arr();
            case '"':
                return str();
            case 't':
                expect("true");
                return Boolean.TRUE;
            case 'f':
                expect("false");
                return Boolean.FALSE;
            case 'n':
                expect("null");
                return null;
            default:
                return num();
        }
    }

    private Map<String, Object> obj() {
        Map<String, Object> m = new LinkedHashMap<>();
        i++; // {
        ws();
        if (peek() == '}') {
            i++;
            return m;
        }
        while (true) {
            ws();
            String k = str();
            ws();
            if (peek() != ':') {
                throw new IllegalStateException("expected :");
            }
            i++;
            m.put(k, value());
            ws();
            char c = peek();
            i++;
            if (c == '}') {
                return m;
            }
            if (c != ',') {
                throw new IllegalStateException("expected , or }");
            }
        }
    }

    private List<Object> arr() {
        List<Object> l = new ArrayList<>();
        i++; // [
        ws();
        if (peek() == ']') {
            i++;
            return l;
        }
        while (true) {
            l.add(value());
            ws();
            char c = peek();
            i++;
            if (c == ']') {
                return l;
            }
            if (c != ',') {
                throw new IllegalStateException("expected , or ]");
            }
        }
    }

    private String str() {
        if (peek() != '"') {
            throw new IllegalStateException("expected string");
        }
        i++;
        StringBuilder sb = new StringBuilder();
        while (true) {
            char c = s.charAt(i++);
            if (c == '"') {
                return sb.toString();
            }
            if (c != '\\') {
                sb.append(c);
                continue;
            }
            char e = s.charAt(i++);
            switch (e) {
                case 'n': sb.append('\n'); break;
                case 't': sb.append('\t'); break;
                case 'r': sb.append('\r'); break;
                case 'b': sb.append('\b'); break;
                case 'f': sb.append('\f'); break;
                case 'u':
                    sb.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
                    i += 4;
                    break;
                default: sb.append(e);
            }
        }
    }

    private Double num() {
        int start = i;
        while (i < s.length() && "+-.eE0123456789".indexOf(s.charAt(i)) >= 0) {
            i++;
        }
        return Double.valueOf(s.substring(start, i));
    }

    private void expect(String lit) {
        if (!s.startsWith(lit, i)) {
            throw new IllegalStateException("expected " + lit);
        }
        i += lit.length();
    }

    private char peek() {
        if (i >= s.length()) {
            throw new IllegalStateException("eof");
        }
        return s.charAt(i);
    }

    private void ws() {
        while (i < s.length() && Character.isWhitespace(s.charAt(i))) {
            i++;
        }
    }
}
