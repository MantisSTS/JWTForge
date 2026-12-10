package forge;

import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Swaps token strings wherever they appear in a request.
 *
 * <p>Replacement is done per message element rather than over the raw bytes, so that
 * Burp recalculates Content-Length and the request stays well formed when the new
 * token is a different length to the old one.
 */
final class Rewriter {

    static final class Result {
        final HttpRequest request;
        final int swapped;
        final List<String> places;

        Result(HttpRequest request, int swapped, List<String> places) {
            this.request = request;
            this.swapped = swapped;
            this.places = places;
        }
    }

    private Rewriter() {
    }

    /** Every place a JWT can be read from in one request. */
    static String harvestable(HttpRequest req) {
        StringBuilder sb = new StringBuilder();
        sb.append(req.path()).append('\n');
        for (HttpHeader h : req.headers()) {
            sb.append(h.value()).append('\n');
        }
        sb.append(req.bodyToString());
        return sb.toString();
    }

    static Result apply(HttpRequest req, Map<String, String> swaps) {
        if (swaps.isEmpty()) {
            return new Result(req, 0, List.of());
        }
        HttpRequest out = req;
        Set<String> places = new LinkedHashSet<>();
        int count = 0;

        for (HttpHeader h : new ArrayList<>(req.headers())) {
            String value = h.value();
            String updated = replace(value, swaps);
            if (!updated.equals(value)) {
                out = out.withUpdatedHeader(h.name(), updated);
                places.add("header " + h.name());
                count++;
            }
        }

        String path = req.path();
        String newPath = replace(path, swaps);
        if (!newPath.equals(path)) {
            out = out.withPath(newPath);
            places.add("query string");
            count++;
        }

        String body = req.bodyToString();
        if (body != null && !body.isEmpty()) {
            String newBody = replace(body, swaps);
            if (!newBody.equals(body)) {
                out = out.withBody(newBody);
                places.add("body");
                count++;
            }
        }
        return new Result(out, count, new ArrayList<>(places));
    }

    private static String replace(String text, Map<String, String> swaps) {
        if (text == null || text.isEmpty()) {
            return text;
        }
        String result = text;
        for (Map.Entry<String, String> e : swaps.entrySet()) {
            if (result.contains(e.getKey())) {
                result = result.replace(e.getKey(), e.getValue());
            }
        }
        return result;
    }
}
