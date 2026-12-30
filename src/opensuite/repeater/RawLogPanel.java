package opensuite.repeater;

import opensuite.core.Settings;
import opensuite.repeater.f5.F5Log;
import opensuite.repeater.f5.FieldSuggestion;
import opensuite.ui.WebLinks;
import opensuite.ui.HexView;
import opensuite.ui.Hotkeys;
import opensuite.ui.PrettyPrint;
import opensuite.ui.Ui;
import opensuite.ui.settings.InterfacePages;

import javax.swing.*;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.text.*;
import javax.swing.undo.UndoManager;
import java.awt.*;
import java.awt.datatransfer.DataFlavor;
import java.awt.event.ActionEvent;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.function.Consumer;

/** A temporary, per-tab view with no message, service, suite clipboard or extension context. */
final class RawLogPanel extends JPanel {
    private final Settings settings;
    private final Consumer<String> changed = key -> {
        if (key != null && key.startsWith("editor.request.")) SwingUtilities.invokeLater(this::rebuild);
    };
    final JTextArea input = text(true), raw = text(false), pretty = text(false), details = text(false);
    private final JTextArea headers = text(false);
    final HexView hex = new HexView(false);
    final JTabbedPane views = new JTabbedPane();
    private final JScrollPane entry = Ui.scroll(input), rawView = Ui.scroll(raw), prettyView = Ui.scroll(pretty),
            headerView = Ui.scroll(headers);
    final JComboBox<String> events = new JComboBox<>();
    final JLabel status = Ui.bold("Paste a BIG-IP event");
    private final JButton open = button("Open Raw", () -> views.setSelectedComponent(rawView));
    private final JButton assist = button("AI Assist", this::assist);
    private Preview current;
    private final UndoManager undo = new UndoManager();
    private final Timer debounce = new Timer(250, e -> parse());
    private SwingWorker<Batch, Void> worker;
    private long revision;
    private boolean disposed, filling;
    private List<Preview> previews = List.of();

    RawLogPanel(Settings settings, Runnable back) {
        super(new BorderLayout(0, 6));
        this.settings = settings;
        setBorder(Ui.pad(6, 8, 6, 8));
        // Don't let a stale menu bar selection act on the hidden draft.
        for (Hotkeys.Action action : Hotkeys.ACTIONS) {
            if (!action.category().equals("Switch tab") && !action.category().equals("Tab"))
                Hotkeys.act(this, action.name(), () -> {});
        }
        views.setFont(Ui.PLAIN);
        views.setTabLayoutPolicy(JTabbedPane.SCROLL_TAB_LAYOUT);
        rebuild();
        settings.addListener(changed);
        JPanel top = new JPanel(new BorderLayout());
        top.add(Ui.row(Ui.bold("Request  /  Offline"), events, status), BorderLayout.CENTER);
        top.add(button("Back to draft", back), BorderLayout.EAST);
        events.setFont(Ui.PLAIN);
        events.setVisible(false);
        events.addActionListener(e -> {
            if (!filling) select(events.getSelectedIndex() - 1);
        });
        add(top, BorderLayout.NORTH);
        details.setLineWrap(true);
        details.setWrapStyleWord(true);
        JPanel side = new JPanel(new BorderLayout(0, 6));
        side.add(Ui.bold("Observed target"), BorderLayout.NORTH);
        side.add(Ui.scroll(details), BorderLayout.CENTER);
        side.setPreferredSize(new Dimension(Ui.wide(345), 120));
        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, views, side);
        split.setResizeWeight(0.7);
        split.setDividerLocation(0.7);
        split.setBorder(null);
        add(split, BorderLayout.CENTER);

        open.setEnabled(false);
        assist.setEnabled(false);
        JPanel actions = Ui.row(button("Paste", input::paste), button("Select all", input::selectAll),
                button("Undo", this::undo), button("Clear", this::clear), button("Parse again", this::parse), open);
        JPanel bottom = new JPanel(new BorderLayout(0, 4));
        bottom.add(actions, BorderLayout.CENTER);
        bottom.add(assist, BorderLayout.EAST);
        bottom.add(Ui.label("UTF-8 of received text only. Pretty is for display. Back to draft discards the log."), BorderLayout.SOUTH);
        add(bottom, BorderLayout.SOUTH);
        views.addChangeListener(e -> {
            for (Component c : actions.getComponents()) if (c != open) c.setEnabled(views.getSelectedComponent() == entry);
        });

        debounce.setRepeats(false);
        undo.setLimit(50);
        input.getDocument().addUndoableEditListener(undo);
        input.getActionMap().put("opensuite-undo", new AbstractAction() {
            @Override public void actionPerformed(ActionEvent e) { undo(); }
        });
        input.getInputMap().put(KeyStroke.getKeyStroke("control Z"), "opensuite-undo");
        // Swing's default text import normalises CRLF. Insert the String flavour directly.
        input.setTransferHandler(new TransferHandler() {
            @Override public boolean importData(JComponent c, java.awt.datatransfer.Transferable data) {
                try {
                    input.replaceSelection((String) data.getTransferData(DataFlavor.stringFlavor));
                    return true;
                } catch (Exception ignored) { status.setText("Paste plain text."); return false; }
            }
        });
        ((AbstractDocument) input.getDocument()).setDocumentFilter(new DocumentFilter() {
            @Override public void replace(FilterBypass fb, int p, int n, String s, AttributeSet attrs)
                    throws BadLocationException {
                if ((long) fb.getDocument().getLength() - n + (s == null ? 0 : s.length()) > F5Log.MAX_CHARS) {
                    invalidateResult();
                    status.setText("Paste rejected (limit 1,048,576 characters). Input unchanged.");
                } else super.replace(fb, p, n, s, attrs);
            }
        });
        input.getDocument().addDocumentListener(new DocumentListener() {
            @Override public void insertUpdate(DocumentEvent e) { edit(); }
            @Override public void removeUpdate(DocumentEvent e) { edit(); }
            @Override public void changedUpdate(DocumentEvent e) {}
        });
    }

    private void rebuild() {
        if (disposed) return;
        Component keep = views.getSelectedComponent();
        views.removeAll();
        String prefix = "editor.request.";
        for (String name : InterfacePages.ordered(settings, prefix + "order", InterfacePages.REQUEST_VIEWS)) {
            if (!name.equals("Raw") && !settings.getBool(InterfacePages.viewKey(prefix, name, "show"),
                    InterfacePages.viewShownByDefault(name))) continue;
            switch (name) {
                case "Pretty" -> views.addTab(name, prettyView);
                case "Raw" -> views.addTab(name, rawView);
                case "Headers" -> views.addTab(name, headerView);
                case "Hex" -> views.addTab(name, hex);
            }
        }
        views.addTab("Raw Log", entry);
        views.setSelectedComponent(keep != null && views.indexOfComponent(keep) >= 0 ? keep : entry);
    }

    private static JTextArea text(boolean editable) {
        JTextArea area = new JTextArea();
        area.setFont(Ui.MONO);
        area.setEditable(editable);
        area.setTabSize(4);
        return area;
    }

    private static JButton button(String label, Runnable action) {
        JButton b = Ui.button(label);
        b.addActionListener(e -> action.run());
        return b;
    }

    private void undo() { if (undo.canUndo()) undo.undo(); }
    void focusInput() { input.requestFocusInWindow(); }

    private void edit() {
        invalidateResult();
        if (disposed || input.getDocument().getLength() == 0) status.setText("Paste a BIG-IP event");
        else { status.setText("Reading..."); debounce.restart(); }
    }

    void clear() {
        input.setText("");
        undo.discardAllEdits();
        invalidateResult();
        status.setText("Paste a BIG-IP event");
    }

    void dispose() {
        disposed = true;
        settings.removeListener(changed);
        clear();
    }

    private void invalidateResult() {
        revision++;
        debounce.stop();
        if (worker != null) worker.cancel(true);
        worker = null;
        previews = List.of();
        filling = true;
        events.removeAllItems();
        events.setVisible(false);
        filling = false;
        select(-1);
    }

    private record Preview(F5Log.Event event, byte[] bytes, String formatted, String info) {}
    private record Batch(F5Log.Result result, List<Preview> items) {}

    void parse() {
        invalidateResult();
        if (disposed || input.getDocument().getLength() == 0) return;
        String source = input.getText();
        long version = revision;
        status.setText("Reading...");
        worker = new SwingWorker<>() {
            @Override protected Batch doInBackground() {
                var result = F5Log.parse(source);
                return new Batch(result, result.events().stream().map(RawLogPanel::preview).toList());
            }
            @Override protected void done() {
                if (disposed || version != revision || isCancelled()) return;
                worker = null;
                try {
                    Batch batch = get();
                    previews = batch.items();
                    if (previews.isEmpty()) {
                        status.setText("UNSUPPORTED");
                        details.setText(batch.result().problem());
                    } else if (previews.size() == 1) select(0);
                    else {
                        filling = true;
                        events.addItem("Choose event");
                        for (Preview item : previews) events.addItem("Event " + item.event.id() + " @ " + item.event.offset());
                        filling = false;
                        events.setVisible(true);
                        status.setText("SELECT_EVENT");
                    }
                } catch (Exception ignored) {
                    invalidateResult();
                    status.setText("Could not read this event. Check the export.");
                }
            }
        };
        worker.execute();
    }

    private static Preview preview(F5Log.Event e) {
        if (Thread.currentThread().isInterrupted()) throw new CancellationException();
        String formatted = e.request();
        if (formatted != null) {
            try { formatted = PrettyPrint.wrapLongLines(PrettyPrint.message(formatted, ""), 4096); }
            catch (RuntimeException ignored) { formatted = e.request(); }
        }
        var t = e.target();
        StringBuilder info = new StringBuilder("Host   ").append(value(t.host())).append("\nPort   ")
                .append(value(t.port())).append("\nScheme ").append(value(t.scheme())).append("\n");
        for (String source : t.sources()) info.append(source).append('\n');
        info.append("\n").append(e.profile()).append(" @ ").append(e.offset())
                .append(" (event start)\n").append(e.changes()).append('\n');
        if (e.request() != null) {
            info.append("Body bytes (UTF-8)  ").append(e.bodyBytes() < 0 ? "unknown" : e.bodyBytes()).append('\n');
            info.append(e.request().equals(formatted) ? "Pretty unchanged.\n" : "Pretty changed layout. See Raw for the original.\n");
        }
        if (!e.warnings().isEmpty()) info.append("\nWarnings\n").append(e.warnings()).append('\n');
        info.append("\nEvent fields (").append(e.profile()).append(")\n");
        e.fields().forEach((key, val) -> {
            if (!key.equals("request") && !key.equals("response")) info.append(key).append(" = ").append(val).append('\n');
        });
        return new Preview(e, e.bytes(), formatted, info.toString());
    }

    private static String value(String s) { return s == null ? "" : s; }

    private void select(int index) {
        Preview p = index < 0 ? null : previews.get(index);
        current = p;
        assist.setEnabled(p != null);
        open.setEnabled(p != null && p.bytes != null);
        raw.setText(p == null ? "" : p.event.request());
        pretty.setText(p == null ? "" : p.formatted);
        headers.setText(p == null ? "" : String.join("\n", p.event.headers()));
        hex.setData(p == null ? null : p.bytes);
        details.setText(p == null ? "" : p.info);
        for (JTextArea a : List.of(raw, pretty, headers, details)) a.setCaretPosition(0);
        if (p != null) status.setText(p.event.status().name() + "   " + p.event.profile()
                + (p.bytes == null ? "" : "   " + p.bytes.length + " bytes"));
        else if (!previews.isEmpty()) status.setText("SELECT_EVENT");
    }

    private void assist() {
        Preview before = current;
        if (before == null) return;
        long version = revision;
        FieldSuggestion session = new FieldSuggestion(before.event, version);
        JDialog dialog = new JDialog(SwingUtilities.getWindowAncestor(this), "AI Assist", Dialog.ModalityType.APPLICATION_MODAL);
        dialog.setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);
        JTextArea prompt = text(false), answer = text(true);
        prompt.setText(session.prompt());
        prompt.setCaretPosition(0);
        prompt.setLineWrap(true);
        prompt.setWrapStyleWord(true);
        JLabel note = Ui.label("Review the synthetic example. Paste and submit it yourself if permitted.");
        JButton copy = button("Copy prompt & open ChatGPT", () -> {
            try {
                Toolkit.getDefaultToolkit().getSystemClipboard().setContents(
                        new java.awt.datatransfer.StringSelection(session.prompt()), null);
            } catch (RuntimeException e) { note.setText("Clipboard unavailable. Select and copy the prompt manually."); return; }
            note.setText("Copied. If your browser does not open, visit https://chatgpt.com/ manually.");
            Thread.startVirtualThread(() -> WebLinks.launch("https://chatgpt.com/"));
        });
        JButton apply = Ui.button("Import AI result");
        apply.addActionListener(e -> {
            if (answer.getDocument().getLength() > 4096) { note.setText("Maximum response length is 4,096 characters."); return; }
            String json = answer.getText();
            apply.setEnabled(false);
            new SwingWorker<Preview, Void>() {
                @Override protected Preview doInBackground() {
                    var candidate = session.read(json, version);
                    return candidate == null ? null : preview(candidate);
                }
                @Override protected void done() {
                    if (!dialog.isDisplayable() || current != before || revision != version) return;
                    apply.setEnabled(true);
                    Preview candidate;
                    try { candidate = get(); }
                    catch (Exception ex) {
                        note.setText(ex.getCause() instanceof IllegalArgumentException x ? x.getMessage() : "Invalid result.");
                        return;
                    }
                    if (candidate == null) { note.setText("Uncertain. Preview unchanged."); return; }
                    String a = value(before.event.request()), b = value(candidate.event.request());
                    if (a.equals(b)) { note.setText("No differences. Preview unchanged."); return; }
                    JTextArea diff = text(false);
                    int at = java.util.Arrays.mismatch(a.getBytes(java.nio.charset.StandardCharsets.UTF_8), candidate.bytes);
                    diff.setText(candidate.event.profile() + "   First differing UTF-8 byte " + at
                            + "\n\n- Current request\n" + a + "\n\n+ Local candidate\n" + b);
                    diff.setCaretPosition(0);
                    JScrollPane view = Ui.scroll(diff);
                    view.setPreferredSize(new Dimension(650, 340));
                    int choice = JOptionPane.showConfirmDialog(dialog, view, "Use this local preview?", JOptionPane.OK_CANCEL_OPTION);
                    if (choice != JOptionPane.OK_OPTION || current != before || revision != version) return;
                    var updated = new java.util.ArrayList<>(previews);
                    updated.set(before.event.id() - 1, candidate);
                    previews = List.copyOf(updated);
                    revision++;
                    select(candidate.event.id() - 1);
                    dialog.dispose();
                }
            }.execute();
        });
        JPanel body = new JPanel(new BorderLayout(0, 6));
        body.setBorder(Ui.pad(8, 8, 8, 8));
        body.add(note, BorderLayout.NORTH);
        JPanel panes = new JPanel(new GridLayout(2, 1, 0, 6));
        panes.add(Ui.scroll(prompt));
        panes.add(Ui.scroll(answer));
        body.add(panes, BorderLayout.CENTER);
        body.add(Ui.row(copy, apply, button("Close", dialog::dispose)), BorderLayout.SOUTH);
        dialog.add(body);
        dialog.setSize(720, 540);
        dialog.setLocationRelativeTo(this);
        dialog.setVisible(true);
    }
}
