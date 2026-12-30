package opensuite.repeater.f5;

import java.net.IDN;
import java.net.Inet6Address;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static java.nio.charset.StandardCharsets.UTF_8;
import static opensuite.repeater.f5.F5Log.*;

/** Advisory checks on text. No repairs, DNS lookups or default ports. */
final class HttpEvidence {
    private final List<String> notes = new ArrayList<>(), sources = new ArrayList<>();
    private boolean partial, ambiguous, conflict, hostSeen;
    private String authority, host, port, scheme;

    static Event inspect(int id, String profile, int offset, Map<String, String> fields, String warning, boolean duplicate) {
        return new HttpEvidence().event(id, profile, offset, fields, warning, duplicate);
    }

    private Event event(int id, String profile, int offset, Map<String, String> fields, String warning, boolean duplicate) {
        String request = fields.get("request");
        if (request != null && request.isEmpty()) request = null;
        if (!warning.isEmpty()) {
            note(warning);
            partial = warning.startsWith("Unclosed");
            ambiguous = !partial;
        }
        if (duplicate) uncertain("Multiple request fields. No field selected.");
        List<String> headers = new ArrayList<>();
        int length = -1;
        if (request != null) {
            int p = 0;
            boolean ended = false, first = true, h2 = false;
            List<String> sizes = new ArrayList<>();
            String transfer = null;
            boolean encoded = false;
            while (p < request.length()) {
                checkCancelled();
                int end = request.indexOf('\n', p);
                int next = end < 0 ? request.length() : end + 1;
                if (end < 0) end = next;
                else if (end > p && request.charAt(end - 1) == '\r') end--;
                else note("Bare LF in HTTP header block.");
                String line = request.substring(p, end);
                p = next;
                if (first) {
                    first = false;
                    h2 = startLine(line);
                    if (!line.startsWith(":")) continue;
                }
                if (line.isEmpty()) { ended = true; break; }
                if (headers.size() == 4096) throw new IllegalArgumentException("Header limit");
                headers.add(line);
                int colon = line.indexOf(':', 1);
                if (colon < 1) { note("Malformed header on line " + (headers.size() + 1)); continue; }
                String key = line.substring(0, colon).toLowerCase(Locale.ROOT);
                String value = line.substring(colon + 1).strip();
                switch (key) {
                    case "host" -> {
                        if (hostSeen) conflict("Repeated Host fields.");
                        hostSeen = true;
                        authority(value, "Host");
                    }
                    case ":authority" -> { h2 = true; authority(value, ":authority"); }
                    case ":scheme" -> { h2 = true; scheme(value, ":scheme"); }
                    case "content-length" -> sizes.add(value);
                    case "transfer-encoding" -> transfer = value;
                    case "content-encoding" -> encoded = !value.equalsIgnoreCase("identity");
                    case "content-type" -> {
                        String type = value.toLowerCase(Locale.ROOT);
                        if (type.contains("application/octet-stream")
                                || type.contains("charset=") && !type.contains("utf-8") && !type.contains("us-ascii")) encoded = true;
                    }
                }
            }
            if (h2) note("HTTP/2 text representation. Frame boundaries are unavailable.");
            if (!ended) loss("Missing header delimiter. Body length unknown.");
            if (request.contains("****") || request.contains("[REDACTED]")) loss("Possible masking in request.");
            if (request.indexOf('\ufffd') >= 0 || !UTF_8.newEncoder().canEncode(request)) loss("Character replacement. Original bytes unavailable.");
            if (request.chars().anyMatch(c -> c < 32 && c != '\t' && c != '\r' && c != '\n')) loss("Possible binary data in text.");
            if (request.contains("%22")) note("%22 retained. It may represent an exported quote or literal URL encoding.");
            if (request.contains("\\r\\n")) note("Literal backslashes retained. Check for another export layer.");
            if (request.contains("[truncated]") || "true".equalsIgnoreCase(fields.get("truncated"))) loss("Truncation indicated.");
            if (sizes.size() > 1 || !sizes.isEmpty() && transfer != null) uncertain("Conflicting or repeated HTTP framing fields.");
            if (ended) {
                String body = request.substring(p);
                length = body.getBytes(UTF_8).length;
                if (encoded || partial || h2 || transfer != null || ambiguous) {
                    if (!sizes.isEmpty()) note("Content-Length comparison unavailable for this representation.");
                    if (encoded) note("Encoded or binary content kept as supplied.");
                    if ("chunked".equalsIgnoreCase(transfer) && !completeChunks(body.getBytes(UTF_8)))
                        loss("Incomplete or malformed chunk framing.");
                } else if (!sizes.isEmpty()) {
                    String size = sizes.getFirst();
                    try {
                        if (!size.matches("[0-9]+")) throw new NumberFormatException();
                        long declared = Long.parseLong(size);
                        if (declared > length) loss("Short body against Content-Length " + declared + " (UTF-8 comparison).");
                        if (declared < length) uncertain("More UTF-8 bytes than Content-Length " + declared + ". Check export escaping.");
                    } catch (NumberFormatException e) { uncertain("Invalid Content-Length."); }
                }
            }
        }
        String protocol = fields.get("protocol");
        if ("https".equalsIgnoreCase(protocol) || "http".equalsIgnoreCase(protocol)) scheme(protocol, "F5 protocol (inferred)");
        String dest = fields.get("dest_port");
        if (dest != null && !dest.isEmpty()) port(dest, "F5 dest_port (observed VIP)");
        if (host == null) note("No usable Host or authority.");
        if (scheme == null) note("Scheme unknown.");
        if (port == null) note("Port unknown.");
        Target target = conflict ? new Target(null, null, null, null, sources) : new Target(authority, host, port, scheme, sources);
        Status status = duplicate ? Status.AMBIGUOUS : request == null ? Status.METADATA_ONLY
                : partial ? Status.PARTIAL : ambiguous ? Status.AMBIGUOUS : Status.EXTRACTED;
        String changes = profile + " decoded once per layer"
                + (profile.endsWith("ASM KV") ? " (quoted escapes including CR/LF)" : "")
                + ". Request text only. No URL decoding, decompression or HTTP repairs.";
        return new Event(id, profile, offset, fields, request, headers, length, target, status, String.join("\n", notes), changes, warning);
    }

    private void note(String message) {
        if (notes.size() < 40 && !notes.contains(message)) notes.add(message);
        else if (notes.size() == 40) notes.add("More diagnostics omitted.");
    }
    private void loss(String message) { partial = true; note(message); }
    private void uncertain(String message) { ambiguous = true; note(message); }
    private void conflict(String message) { conflict = true; uncertain(message); }

    private boolean startLine(String line) {
        if (line.startsWith(":")) return true;
        String[] parts = line.split(" ", 3);
        if (parts.length != 3 || parts[0].isEmpty() || parts[1].isEmpty() || !parts[2].matches("HTTP/(1\\.[01]|2(\\.0)?)"))
            note("Unusual request line. Text retained.");
        if (parts.length >= 2) {
            String uri = parts[1];
            int colon = uri.indexOf("://");
            if (colon > 0 && (uri.substring(0, colon).equalsIgnoreCase("http") || uri.substring(0, colon).equalsIgnoreCase("https"))) {
                scheme(uri.substring(0, colon), "absolute-form");
                String rest = uri.substring(colon + 3);
                authority(rest.split("[/?#]", 2)[0], "absolute-form");
            }
        }
        return parts.length == 3 && parts[2].startsWith("HTTP/2");
    }

    private void authority(String value, String source) {
        sources.add(source + " = " + value);
        try {
            int end;
            if (value.startsWith("[")) {
                end = value.indexOf(']') + 1;
                if (end <= 2 || value.contains("%")) throw new IllegalArgumentException();
                Inet6Address.ofLiteral(value.substring(1, end - 1));
            } else {
                end = value.indexOf(':');
                if (end < 0) end = value.length();
                if (end == 0 || end > 254) throw new IllegalArgumentException();
                String name = IDN.toASCII(value.substring(0, end), IDN.USE_STD3_ASCII_RULES);
                if (name.equals(".") || name.length() > 254) throw new IllegalArgumentException();
                if (name.matches("[0-9.]+")) java.net.Inet4Address.ofLiteral(name);
            }
            String observed = value.substring(0, end);
            if (host != null && !host.equalsIgnoreCase(observed)) conflict("Conflicting authorities.");
            if (end < value.length()) {
                if (value.charAt(end) != ':') throw new IllegalArgumentException();
                port(value.substring(end + 1), source);
            }
            if (authority == null || end < value.length()) authority = value;
            host = observed;
        } catch (IllegalArgumentException e) { conflict("Invalid authority. Check original field."); }
    }

    private void port(String value, String source) {
        sources.add("Port from " + source + " = " + value);
        if (!value.matches("[0-9]{1,5}") || Integer.parseInt(value) == 0 || Integer.parseInt(value) > 65535)
            conflict("Invalid port.");
        else if (port != null && !port.equals(value)) conflict("Conflicting ports.");
        else port = value;
    }

    private void scheme(String value, String source) {
        sources.add("Scheme from " + source + " = " + value);
        if (!value.equalsIgnoreCase("https") && !value.equalsIgnoreCase("http")) conflict("Unknown scheme.");
        else if (scheme != null && !scheme.equalsIgnoreCase(value)) conflict("Conflicting schemes.");
        else if (scheme == null) scheme = value;
    }

    private static boolean completeChunks(byte[] data) {
        int p = 0;
        while (p < data.length) {
            int first = p;
            while (p < data.length && data[p] != '\r' && data[p] != ';') p++;
            if (p == first || p - first > 8) return false;
            int size;
            try { size = Integer.parseInt(new String(data, first, p - first, UTF_8), 16); }
            catch (NumberFormatException e) { return false; }
            while (p < data.length && data[p] != '\r') p++;
            if (!crlf(data, p) || size < 0 || size > data.length - p - 2) return false;
            p += 2 + size;
            if (size == 0) {
                while (p < data.length && !crlf(data, p)) {
                    while (p < data.length && data[p] != '\r') p++;
                    if (!crlf(data, p)) return false;
                    p += 2;
                }
                return crlf(data, p) && p + 2 == data.length;
            }
            if (!crlf(data, p)) return false;
            p += 2;
        }
        return false;
    }

    private static boolean crlf(byte[] data, int p) {
        return p + 1 < data.length && data[p] == '\r' && data[p + 1] == '\n';
    }
}
