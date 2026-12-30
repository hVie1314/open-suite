package opensuite.repeater.f5;

import opensuite.core.Json;
import opensuite.core.JsonValue;
import opensuite.testkit.Harness;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CancellationException;

import static java.nio.charset.StandardCharsets.UTF_8;
import static opensuite.testkit.Expect.*;

public final class F5LogTest {
    private static String fixture(String name) {
        try { return Files.readString(Path.of("tests/fixtures/f5-synthetic", name)); }
        catch (IOException e) { throw new AssertionError(e); }
    }

    private static void matches(F5Log.Event event, JsonValue expected) {
        equal(event.status().name(), expected.get("expected_status").asString(), "status");
        equal(event.target().authority(), expected.get("observed_authority").asString(), "authority");
        String text = expected.get("expected_request_text").asString();
        if (text == null) {
            isNull(event.request(), "no invented request");
        } else {
            equal(Arrays.mismatch(text.getBytes(UTF_8), event.bytes()), -1, "first different byte");
            equal(event.bytes().length, expected.get("expected_utf8_bytes").asInt(), "UTF-8");
            equal(event.bodyBytes(), expected.get("body_utf8_bytes").asInt(), "body size");
            equal(event.headers(), Arrays.stream(text.substring(0, text.indexOf("\r\n\r\n"))
                    .split("\r\n")).skip(1).toList(), "ordered fields");
        }
    }

    private static F5Log.Event kv(String http) {
        return F5Log.parse("ASM:request=" + Json.quote(http)).events().getFirst();
    }

    public void run() {
        Harness.suite("F5 log evidence");
        List<JsonValue> cases = JsonValue.parse(fixture("expected.json"), true).get("cases").asArray();
        for (JsonValue item : cases) {
            String name = item.get("file").asString();
            Harness.test(name, () -> {
                var result = F5Log.parse(fixture(name));
                equal(result.status().name(), item.get("expected_status").asString(), "selection");
                if (name.startsWith("09")) {
                    equal(result.events().size(), 2, "both records");
                    matches(result.events().get(0), cases.get(0));
                    matches(result.events().get(1), cases.get(7));
                } else matches(result.events().getFirst(), item);
            });
        }
        Harness.test("a cut metadata value ends before the next syslog prefix", () -> {
            var batch = F5Log.parse("<134>host ASM:vs_name=\"/cut\n\n" + fixture("01-asm.log"));
            equal(batch.events().getFirst().status(), F5Log.Status.METADATA_ONLY, "cut before request");
            isTrue(batch.events().getFirst().warnings().contains("Unclosed"), "cut warning");
            equal(batch.events().getLast().fields().get("support_id"), "18205860747014045721", "ID");
        });
        Harness.test("percent escapes in XML, masks and a mismatched length stay visible", () -> {
            String xml = "<doc id=%22a%22>****</doc>  ";
            var event = kv("POST / HTTP/1.1\r\nHost: lab.test\r\nContent-Length: 24\r\n\r\n" + xml);
            isTrue(event.request().endsWith(xml), "all text");
            equal(event.status(), F5Log.Status.PARTIAL, "mask");
            isTrue(event.warnings().contains("%22") && event.warnings().contains("mask"), "limitations");
        });
        Harness.test("binary replacement and an unknown escape are retained", () -> {
            var event = F5Log.parse("ASM:request=\"POST / HTTP/1.1\\r\\nHost: a.test\\r\\nContent-Length: 1\\r\\n\\r\\n\u001f�\\0\"").events().getFirst();
            isTrue(event.request().endsWith("\u001f�\\0"), "unknown bytes");
            isTrue(event.warnings().contains("binary") && event.warnings().contains("replacement"), "loss");
            equal(event.status(), F5Log.Status.PARTIAL, "irrecoverable");
        });
        Harness.test("literal escapes, key-like values and bare LF", () -> {
            String text = "POST / HTTP/1.1\nHost: a.test\n\nresponse=\"x\",request=\"y\"\\r\\n\n\n ";
            equal(kv(text).request(), text, "one layer");
            equal(F5Log.parse("id,request\r\n1,\"" + text.replace("\"", "\"\"") + "\"").events().getFirst().request(), text, "CSV");
            equal(F5Log.parse("ASM:request=\"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n\"").events().getFirst().bodyBytes(), 0, "physical CRLF");
        });
        Harness.test("partial fields and unknown shape", () -> {
            equal(F5Log.parse("ASM:request=\"GET / HTTP/1.1\\r\\nHost: a.test").status(), F5Log.Status.PARTIAL, "no delimiter");
            equal(F5Log.parse("ASM:request=\"\"").status(), F5Log.Status.METADATA_ONLY, "empty");
            equal(F5Log.parse("GET / HTTP/1.1").status(), F5Log.Status.UNSUPPORTED, "not a wrapper");
            equal(F5Log.parse("ASM:response=\"GET / HTTP/1.1\",headers=\"Host: x\"").status(), F5Log.Status.METADATA_ONLY, "wrong field");
            equal(F5Log.parse("ASM:request=\"a\",request=\"b\"").status(), F5Log.Status.AMBIGUOUS, "two sources");
        });
        Harness.test("target provenance, text HTTP/2 and missing scheme", () -> {
            var target = kv("GET / HTTP/1.1\r\nHost: Tên.test.:443\r\n\r\n").target();
            equal(target.host(), "Tên.test.", "spelling");
            equal(target.port(), "443", "port");
            isNull(target.scheme(), "no protocol guess");
            equal(kv("GET https://a.test/ HTTP/1.1\r\nHost: b.test\r\n\r\n").status(), F5Log.Status.AMBIGUOUS, "conflict");
            equal(kv("GET / HTTP/2\r\n:authority: 192.0.2.2\r\n:scheme: https\r\n\r\n").target().host(), "192.0.2.2", "IPv4");
            equal(kv("GET / HTTP/1.1\r\nHost: a.test:70000\r\n\r\n").status(), F5Log.Status.AMBIGUOUS, "bad port");
        });
        Harness.test("framing conflicts and incomplete chunks", () -> {
            String chunk = "POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n";
            equal(kv(chunk + "\r\n3\r\nx").status(), F5Log.Status.PARTIAL, "short chunk");
            isTrue(kv(chunk + "Content-Length: 3\r\n\r\n0\r\n\r\n").warnings().contains("framing"), "conflict");
        });
        Harness.test("AI can select only a constant field name in the same snapshot", () -> {
            String secret = "DO_NOT_EXPORT";
            String text = "GET /" + secret + " HTTP/1.1\\r\\nHost: internal.test\\r\\n\\r\\n";
            var e = F5Log.parse("ASM:" + secret + "=\"abc\",raw_request=\"" + text + "\",cookie=\"ticket\"").events().getFirst();
            var session = new FieldSuggestion(e, 4);
            String prompt = session.prompt();
            for (String value : List.of(secret, "internal.test", "ticket", "cookie"))
                isFalse(prompt.contains(value), "no input values or unrecognised keys");
            String sample = prompt.lines().filter(s -> s.startsWith("{\"version\"")).findFirst().orElseThrow();
            isNull(session.read(sample, 4), "uncertain leaves previous result");
            String candidate = sample.replace("uncertain", "candidate").replace("null", "\"f1\"");
            equal(session.read(candidate, 4).request(), text.replace("\\r\\n", "\r\n"), "local text only");
            for (String invalid : List.of(candidate.replace("f1\"", "f9\""), candidate.replace("kv", "json"),
                    candidate.replace("candidate", "run"), candidate + "{}", candidate.replace("{", "{\"version\":1,"),
                    candidate.replace("{", "{\"target\":0,"), candidate.replace("[]", "[[[]]]"), candidate.repeat(99))) {
                try { session.read(invalid, 4); throw new AssertionError("accepted invalid answer"); }
                catch (IllegalArgumentException expected) { /* rejected */ }
            }
            try { session.read(candidate, 5); throw new AssertionError("stale revision"); }
            catch (IllegalArgumentException expected) { /* rejected */ }
            try { new FieldSuggestion(e, 4).read(candidate, 4); throw new AssertionError("different session"); }
            catch (IllegalArgumentException expected) { /* rejected */ }
        });
        Harness.test("bounded, repeatable and cancellable", () -> {
            equal(F5Log.parse("[".repeat(5000)).status(), F5Log.Status.UNSUPPORTED, "deep nesting");
            equal(F5Log.parse("x".repeat(F5Log.MAX_CHARS + 1)).status(), F5Log.Status.UNSUPPORTED, "size");
            equal(F5Log.parse("ASM:request=\"\"\n".repeat(101)).status(), F5Log.Status.UNSUPPORTED, "event limit");
            String large = "ASM:request=\"" + "a".repeat(200_000);
            equal(F5Log.parse(large), F5Log.parse(large), "repeat");
            Thread.currentThread().interrupt();
            try { F5Log.parse(large); throw new AssertionError("not cancelled"); }
            catch (CancellationException expected) { /* cancelled */ }
            finally { Thread.interrupted(); }
        });
    }
}
