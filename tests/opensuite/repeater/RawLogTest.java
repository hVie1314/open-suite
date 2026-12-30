package opensuite.repeater;

import opensuite.core.*;
import opensuite.testkit.Harness;
import opensuite.ui.MessageEditor;

import javax.swing.*;
import java.awt.Color;
import java.awt.datatransfer.StringSelection;
import java.io.ByteArrayOutputStream;
import java.io.ObjectOutputStream;
import java.lang.reflect.Field;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;

import static java.nio.charset.StandardCharsets.UTF_8;
import static opensuite.testkit.Expect.*;

public final class RawLogTest {
    private static final String CANARY = "CANARY-314159";
    private static final String TEXT = "GET /" + CANARY + " HTTP/1.1\r\nHost: offline.test\r\n\r\n";
    private static final String LOG = "ASM:request=" + Json.quote(TEXT);
    private static final String DRAFT = "GET /draft HTTP/1.1\r\nHost: draft.test\r\n\r\n";

    private static void edt(Runnable r) {
        try { SwingUtilities.invokeAndWait(r); }
        catch (Exception e) { throw new AssertionError(e.getCause()); }
    }

    private static void await(BooleanSupplier condition) {
        boolean[] ready = {false};
        for (int i = 0; i < 200; i++) {
            edt(() -> ready[0] = condition.getAsBoolean());
            if (ready[0]) return;
            try { Thread.sleep(25); } catch (InterruptedException e) { throw new AssertionError(e); }
        }
        throw new AssertionError("Timed out waiting for the preview");
    }

    private static Object field(Object owner, String name) {
        try {
            Field f = owner.getClass().getDeclaredField(name);
            f.setAccessible(true);
            return f.get(owner);
        } catch (Exception e) { throw new AssertionError(e); }
    }

    private static String saved(RepeaterTool tool) {
        try {
            var out = new ByteArrayOutputStream();
            try (var stream = new ObjectOutputStream(out)) { stream.writeObject(tool.saveState()); }
            return out.toString(UTF_8);
        } catch (Exception e) { throw new AssertionError(e); }
    }

    private static RawLogPanel enter(RepeaterTool.RepeaterTab t) {
        MessageEditor request = (MessageEditor) field(t, "reqEditor");
        request.selectView("Raw Log");
        isTrue(t.offline(), "offline");
        return (RawLogPanel) field(t, "log");
    }

    private static JMenuItem item(RepeaterTool tool, RepeaterTool.RepeaterTab t, String name) {
        try {
            var menu = RepeaterTool.class.getDeclaredMethod("tabMenu", java.awt.Component.class);
            menu.setAccessible(true);
            for (var c : ((JPopupMenu) menu.invoke(tool, t)).getComponents()) {
                if (c instanceof JMenuItem action && name.equals(action.getText())) return action;
            }
            throw new AssertionError("No " + name);
        } catch (ReflectiveOperationException e) { throw new AssertionError(e); }
    }

    public void run() {
        Harness.suite("Repeater offline log");
        Harness.test("the input and evidence sidebar both have room after the first layout", () -> {
            RawLogPanel[] panel = new RawLogPanel[1];
            JFrame[] frame = new JFrame[1];
            try {
                edt(() -> {
                    frame[0] = new JFrame();
                    panel[0] = new RawLogPanel(new Settings(), () -> {});
                    frame[0].add(panel[0]);
                    frame[0].setSize(1000, 600);
                    frame[0].setVisible(true);
                });
                await(() -> panel[0].input.getWidth() > 300 && panel[0].details.getWidth() > 150);
            } finally {
                edt(() -> {
                    if (panel[0] != null) panel[0].dispose();
                    if (frame[0] != null) frame[0].dispose();
                });
            }
        });
        Harness.test("empty HTTP tab only, last paste wins, settings, selection, error and disposal", () -> {
            SuiteContext ctx = new SuiteContext();
            RepeaterTool tool = new RepeaterTool();
            RawLogPanel[] p = new RawLogPanel[2];
            var history = ClipboardHistory.shared().entries();
            edt(() -> {
                tool.init(ctx);
                tool.tabs();
                var strip = (JTabbedPane) field(tool, "tabs");
                var one = (RepeaterTool.RepeaterTab) strip.getComponentAt(0);
                for (MessageEditor other : List.of((MessageEditor) field(one, "respEditor"),
                        new MessageEditor(ctx, MessageEditor.REQUEST, true)))
                    equal(((JTabbedPane) field(other, "views")).indexOfTab("Raw Log"), -1, "no shared tab");
                p[0] = enter(one);
                p[0].input.setText("ASM:request=\"" + "a".repeat(300000) + "\"");
                p[0].parse();
                p[0].input.selectAll();
                p[0].input.getTransferHandler().importData(p[0].input, new StringSelection(LOG));
                var two = tool.receiveRequest(new HttpService("draft.test", 80, false), new HttpMessage(Bytes.bytes(DRAFT)), null);
                isTrue(two != one, "do not replace the empty tab");
                p[1] = enter(two);
                p[1].input.setText(LOG + "\nASM:method=\"GET\"");
                ctx.settings().setBool("editor.request.headers.show", true);
            });
            await(() -> p[0].raw.getText().equals(TEXT) && p[1].events.getItemCount() == 3);
            edt(() -> {
                isTrue(p[0].views.indexOfTab("Headers") >= 0, "settings applied");
                for (String name : List.of("Pretty", "Hex", "Raw", "Raw Log")) {
                    p[0].views.setSelectedIndex(p[0].views.indexOfTab(name));
                    equal(Arrays.mismatch(TEXT.getBytes(UTF_8), p[0].hex.getData()), -1, "unchanged bytes");
                }
                isFalse(p[0].raw.isEditable() || p[0].pretty.isEditable(), "read only");
                equal(p[1].raw.getText(), "", "wait for selection");
                p[1].events.setSelectedIndex(1);
                equal(p[1].raw.getText(), TEXT, "chosen event");
                p[1].events.setSelectedIndex(2);
                equal(p[1].raw.getText(), "", "no stale request");
                p[0].input.setText("unsupported");
                p[1].parse();
                p[1].clear();
                ctx.settings().setBool("editor.request.headers.show", false);
            });
            await(() -> p[0].status.getText().equals("UNSUPPORTED"));
            edt(() -> {
                for (var panel : p) equal(panel.hex.getData().length, 0, "no stale bytes");
                equal(ClipboardHistory.shared().entries(), history, "no clipboard history");
                tool.shutdown();
                for (var panel : p) equal(panel.input.getText(), "", "disposed");
            });
        });

        Harness.test("duplicate and reopen copy just the draft after a successful preview", () -> {
            var ctx = new SuiteContext();
            var tool = new RepeaterTool();
            RawLogPanel[] p = new RawLogPanel[1];
            RepeaterTool.RepeaterTab[] tab = new RepeaterTool.RepeaterTab[1];
            edt(() -> {
                tool.init(ctx);
                tool.tabs();
                tab[0] = tool.receiveRequest(new HttpService("draft.test", 80, false), new HttpMessage(Bytes.bytes(DRAFT)), null);
                p[0] = enter(tab[0]);
                p[0].input.setText(LOG);
                p[0].parse();
            });
            await(() -> p[0].raw.getText().equals(TEXT));
            edt(() -> {
                isFalse(saved(tool).contains(CANARY), "preview absent from autosave");
                item(tool, tab[0], "Duplicate tab").doClick(0);
                JTabbedPane tabs = (JTabbedPane) field(tool, "tabs");
                var duplicate = (RepeaterTool.RepeaterTab) tabs.getSelectedComponent();
                isFalse(duplicate.offline(), "duplicate is a draft");
                item(tool, tab[0], "Close tab").doClick(0);
                equal(p[0].input.getText(), "", "closed tab input discarded");
                item(tool, duplicate, "Reopen closed tab").doClick(0);
                equal(ctx.repeaterControl().tabs().size(), 2, "duplicate and reopened");
                for (var row : ctx.repeaterControl().tabs())
                    equal(new String(row.request().raw(), UTF_8), DRAFT, "draft only");
                tool.shutdown();
            });
        });
        Harness.test("buttons, group, hooks, control, project, history and restore see only the draft", () -> {
            var ctx = new SuiteContext();
            var tool = new RepeaterTool();
            AtomicInteger hooks = new AtomicInteger(), probes = new AtomicInteger();
            NetworkConfig.setHttp2Probe(s -> { probes.incrementAndGet(); return false; });
            try {
                edt(() -> {
                    ctx.registerEditorTab((request, editable) -> new ExtensionHooks.EditorTab() {
                        public String caption() { return "Observer"; }
                        public JComponent component() { return new JPanel(); }
                        public HttpMessage edited() { return null; }
                        public boolean enabledFor(HttpService s, HttpMessage m) { setMessage(s, m); return false; }
                        public void setMessage(HttpService s, HttpMessage m) {
                            if (new String(m.raw(), UTF_8).contains(CANARY)) hooks.incrementAndGet();
                        }
                    });
                    tool.init(ctx);
                    tool.tabs();
                    var t = tool.receiveRequest(new HttpService("draft.test", 80, false), new HttpMessage(Bytes.bytes(DRAFT)), null);
                    var control = ctx.repeaterControl();
                    int id = control.tabs().getFirst().id();
                    var result = new HttpClient.Result();
                    result.response = new HttpMessage(Bytes.bytes("HTTP/1.1 204 No Content\r\n\r\n"));
                    t.show(t.prepare(false), result, 2);
                    MessageEditor response = (MessageEditor) field(t, "respEditor");
                    response.showExtra(true);
                    isTrue(response.extraShowing(), "response Diff");
                    int count = ctx.store().size();
                    var view = enter(t);
                    view.input.setText(LOG);
                    view.parse();
                    isNull(t.prepare(false), "no send preparation");
                    isNull(control.send(id), "no send through automation");
                    isFalse(control.edit(id, null, "change", null, null), "draft protected");
                    var group = tool.createGroup("offline", Color.BLUE, List.of(t));
                    group.mode = RepeaterTool.SendMode.PARALLEL;
                    tool.sendGroup(group);
                    isNull(field(tool, "groupSend"), "no batch");
                    ((JButton) field(t, "go")).doClick(0);
                    isFalse(t.sending(), "no worker");
                    equal(ctx.store().size(), count, "no traffic");
                    equal(control.tabs().getFirst().sends(), 1, "history intact");
                    equal(control.tabs().getFirst().response().startLine(), "HTTP/1.1 204 No Content", "old response");
                    isFalse(saved(tool).contains(CANARY), "project");
                    equal(new String(control.tabs().getFirst().request().raw(), UTF_8), DRAFT, "draft");
                    equal(t.service().host(), "draft.test", "target");
                    isTrue(response.extraShowing(), "Diff preserved behind the preview");
                    tool.restoreState(tool.saveState());
                    equal(view.input.getText(), "", "input released");
                    isFalse(saved(tool).contains(CANARY), "restore");
                    equal(hooks.get(), 0, "no extension data");
                    equal(probes.get(), 0, "no protocol probe");
                    tool.shutdown();
                });
            } finally { NetworkConfig.setHttp2Probe(null); }
        });
    }
}
