package opensuite.repeater.f5;

import opensuite.core.JsonValue;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CancellationException;

import static java.nio.charset.StandardCharsets.UTF_8;

/** Read only known envelopes. HTTP text never goes back through an envelope decoder. */
public final class F5Log {
    public static final int MAX_CHARS = 1_048_576;
    private static final int MAX_EVENTS = 100, MAX_FIELDS = 1024;
    private static final Set<String> KNOWN = Set.of("request", "raw_event", "method", "uri",
            "support_id", "dest_ip", "dest_port", "protocol", "request_status", "headers",
            "response", "ip_client", "vs_name", "violations", "response_code", "http_request", "raw_request");

    public enum Status { EXTRACTED, PARTIAL, AMBIGUOUS, METADATA_ONLY, SELECT_EVENT, UNSUPPORTED }

    public record Result(Status status, List<Event> events, String problem) {
        public Result { events = List.copyOf(events); }
    }

    public record Target(String authority, String host, String port, String scheme, List<String> sources) {
        public Target { sources = List.copyOf(sources); }
    }

    public record Event(int id, String profile, int offset, Map<String, String> fields, String request,
                        List<String> headers, int bodyBytes, Target target, Status status,
                        String warnings, String changes, String wrapperWarning) {
        public Event {
            fields = Collections.unmodifiableMap(new LinkedHashMap<>(fields));
            headers = List.copyOf(headers);
        }
        public byte[] bytes() { return request == null ? null : request.getBytes(UTF_8); }
    }

    private final List<Event> events = new ArrayList<>();
    private F5Log() {}

    public static Result parse(String text) {
        checkCancelled();
        if (text.length() > MAX_CHARS) return problem("Input exceeds 1,048,576 characters. Select fewer events.");
        F5Log parser = new F5Log();
        try {
            parser.read(text, "", 0, 0);
            if (parser.events.isEmpty()) return problem("Paste an ASM event, JSON object or CSV with a header.");
            return new Result(parser.events.size() > 1 ? Status.SELECT_EVENT : parser.events.getFirst().status(),
                    parser.events, "");
        } catch (Invalid e) {
            return problem(e.getMessage());
        } catch (CancellationException e) {
            throw e;
        } catch (RuntimeException e) {
            // JSON diagnostics can include fragments of the document.
            return problem("Malformed event. Check quotes, escapes and the wrapper.");
        }
    }

    private static Result problem(String reason) { return new Result(Status.UNSUPPORTED, List.of(), reason); }
    private static final class Invalid extends RuntimeException {
        Invalid(String reason) { super(reason); }
    }

    static void checkCancelled() {
        if (Thread.currentThread().isInterrupted()) throw new CancellationException();
    }

    private void read(String text, String prefix, int offset, int depth) {
        checkCancelled();
        if (depth > 3) throw new Invalid("More than four wrapper layers.");
        int p = skip(text, 0, true);
        if (p >= text.length()) throw new Invalid("No event at character " + (offset + p));
        char first = text.charAt(p);
        if (first == '{' || first == '[') {
            JsonValue root = boundedJson(text.substring(p), 16, 16384);
            if (root.isArray()) {
                int index = 0;
                for (JsonValue row : root.asArray()) json(row, prefix + "JSON[" + index++ + "]", offset + p, depth);
            } else json(root, prefix + "JSON", offset + p, depth);
        } else if (asm(text, p) >= 0) {
            while (p < text.length()) {
                checkCancelled();
                int start = asm(text, p);
                if (start < 0) throw new Invalid("Expected another ASM event at character " + (offset + p));
                p = skip(text, kv(text, start, prefix + "ASM KV", offset + p), true);
            }
        } else csv(text, prefix, offset, depth);
    }

    /** Bound container allocation before the shared JSON reader starts copying subtrees. */
    static JsonValue boundedJson(String text, int depthLimit, int tokenLimit) {
        boolean quoted = false;
        int depth = 0, tokens = 0;
        for (int i = 0; i < text.length(); i++) {
            if ((i & 4095) == 0) checkCancelled();
            char c = text.charAt(i);
            if (quoted && c == '\\') { i++; continue; }
            if (c == '"') quoted = !quoted;
            if (quoted) {
                if (c < 32) throw new Invalid("Unescaped JSON control at character " + i);
                continue;
            }
            if (c == '{' || c == '[') {
                if (++depth > depthLimit) throw new Invalid("JSON nesting limit exceeded at character " + i);
                tokens++;
            } else if (c == '}' || c == ']') depth--;
            else if (c == ',') tokens++;
            if (tokens > tokenLimit) throw new Invalid("Too many JSON elements.");
        }
        return JsonValue.parse(text, true);
    }

    private void json(JsonValue row, String profile, int offset, int depth) {
        if (!row.isObject()) throw new Invalid("Expected an event object at " + profile);
        Map<String, String> fields = new LinkedHashMap<>();
        collect(row, fields);
        JsonValue event = row.get("event");
        if (event != null && event.isObject()) {
            collect(event, fields);
            profile += ".event";
        } else if (event != null && event.isString()) {
            put(fields, "raw_event", event.asString());
        }
        wrapped(fields, profile, offset, depth);
    }

    private static void collect(JsonValue object, Map<String, String> fields) {
        for (String key : object.keys()) {
            JsonValue value = object.get(key);
            if (key.equals("event") || value.isNull()) continue;
            if (value.isString() || value.isNumber() && !key.equalsIgnoreCase("request"))
                put(fields, key, value.asString());
        }
    }

    private static void put(Map<String, String> fields, String key, String value) {
        if (fields.size() >= MAX_FIELDS) throw new Invalid("More than 1,024 fields in an event.");
        if (fields.putIfAbsent(key.toLowerCase(Locale.ROOT), value) != null)
            throw new Invalid("Duplicate field. Check the export.");
    }

    private void wrapped(Map<String, String> fields, String profile, int offset, int depth) {
        if (fields.keySet().stream().noneMatch(KNOWN::contains)) throw new Invalid("No known event fields in " + profile);
        if (fields.containsKey("raw_event")) {
            if (fields.containsKey("request")) throw new Invalid("Both request and raw_event are present.");
            read(fields.get("raw_event"), profile + " > ", offset, depth + 1);
        } else add(profile, offset, fields, "", false);
    }

    private void add(String profile, int offset, Map<String, String> fields, String warning, boolean duplicate) {
        checkCancelled();
        if (events.size() >= MAX_EVENTS) throw new Invalid("More than 100 events. Select a smaller batch.");
        events.add(HttpEvidence.inspect(events.size() + 1, profile, offset, fields, warning, duplicate));
    }

    private static boolean lineEnd(char c) { return c == '\r' || c == '\n'; }

    private static int skip(String s, int p, boolean lines) {
        while (p < s.length() && (s.charAt(p) == ' ' || s.charAt(p) == '\t'
                || lines && (lineEnd(s.charAt(p)) || s.charAt(p) == '\ufeff'))) p++;
        return p;
    }

    private static int asm(String s, int p) {
        for (int i = p; i < s.length() && i - p < 1024; i++) {
            char c = s.charAt(i);
            if (lineEnd(c) || c == '"' || c == '=' || c == ',') break;
            if ((i == p || Character.isWhitespace(s.charAt(i - 1))) && s.startsWith("ASM:", i))
                return skip(s, i + 4, false);
        }
        return -1;
    }

    private int kv(String s, int p, String profile, int offset) {
        Map<String, String> fields = new LinkedHashMap<>();
        String warning = "";
        boolean duplicate = false;
        while (p < s.length()) {
            checkCancelled();
            int key = p;
            while (p < s.length() && (Character.isLetterOrDigit(s.charAt(p)) || "_.-".indexOf(s.charAt(p)) >= 0)) p++;
            String name = s.substring(key, p).toLowerCase(Locale.ROOT);
            p = skip(s, p, false);
            if (name.isEmpty() || p == s.length() || s.charAt(p++) != '=') throw new Invalid("Expected key at character " + key);
            p = skip(s, p, false);
            if (p == s.length() || s.charAt(p++) != '"') throw new Invalid("Expected quoted field at character " + p);
            int start = p;
            StringBuilder value = new StringBuilder();
            boolean closed = false, unknown = false;
            while (p < s.length()) {
                if ((p & 4095) == 0) checkCancelled();
                char c = s.charAt(p++);
                if (c == '"') { closed = true; break; }
                if (lineEnd(c) && asm(s, skip(s, p, false)) >= 0) { p--; break; }
                if (c != '\\' || p == s.length()) { value.append(c); continue; }
                char escape = s.charAt(p++);
                switch (escape) {
                    case 'n' -> value.append('\n');
                    case 'r' -> value.append('\r');
                    case 't' -> value.append('\t');
                    case 'b' -> value.append('\b');
                    case 'f' -> value.append('\f');
                    case '"', '/', '\\' -> value.append(escape);
                    case 'u' -> {
                        if (p + 4 <= s.length() && s.substring(p, p + 4).matches("[0-9a-fA-F]{4}")) {
                            value.append((char) Integer.parseInt(s, p, p + 4, 16));
                            p += 4;
                        } else { unknown = true; value.append("\\u"); }
                    }
                    default -> { unknown = true; value.append('\\').append(escape); }
                }
            }
            if (unknown) warning = "Unknown escape retained near character " + start + ". Check literal vs escaped text.";
            if (name.equals("request") && fields.containsKey(name)) duplicate = true;
            else put(fields, name, value.toString());
            if (!closed) { warning = "Unclosed field at character " + start + " (possible truncation)."; break; }
            p = skip(s, p, false);
            if (p == s.length() || lineEnd(s.charAt(p))) break;
            if (s.charAt(p++) != ',') throw new Invalid("Unexpected text after quote at character " + (p - 1));
            p = skip(s, p, false);
            if (p == s.length() || lineEnd(s.charAt(p))) { warning = "Unclosed event at character " + p; break; }
        }
        if (fields.isEmpty()) throw new Invalid("No ASM fields at character " + p);
        if (duplicate) fields.remove("request");
        add(profile, offset, fields, warning, duplicate);
        return p;
    }

    private void csv(String s, String prefix, int offset, int depth) {
        List<String> columns = null;
        int p = 0;
        while ((p = skip(s, p, true)) < s.length()) {
            int start = p;
            List<String> row = new ArrayList<>();
            do {
                if (row.size() == MAX_FIELDS) throw new Invalid("More than 1,024 CSV columns.");
                boolean quoted = p < s.length() && s.charAt(p) == '"';
                if (quoted) p++;
                StringBuilder cell = new StringBuilder();
                while (p < s.length()) {
                    if ((p & 4095) == 0) checkCancelled();
                    char c = s.charAt(p);
                    if (quoted && c == '"') {
                        p++;
                        if (p == s.length() || s.charAt(p) != '"') { quoted = false; break; }
                    } else if (!quoted && (lineEnd(c) || c == ',')) break;
                    else if (!quoted && c == '"') throw new Invalid("Unexpected CSV quote at character " + p);
                    cell.append(c);
                    p++;
                }
                if (quoted) throw new Invalid("Unclosed CSV cell at character " + start);
                row.add(cell.toString());
                if (p == s.length() || lineEnd(s.charAt(p))) break;
                if (s.charAt(p++) != ',') throw new Invalid("Expected CSV separator at character " + p);
            } while (true);
            if (columns == null) { columns = row; continue; }
            if (columns.size() != row.size()) throw new Invalid("Wrong CSV column count at character " + start);
            Map<String, String> fields = new LinkedHashMap<>();
            for (int i = 0; i < columns.size(); i++) put(fields, columns.get(i).strip(), row.get(i));
            wrapped(fields, prefix + "CSV", offset + start, depth);
        }
    }
}
