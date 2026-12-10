package forge;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.message.HttpRequestResponse;

import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableColumn;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;

/**
 * The "Access control" tab: which session is under test, who it is replayed as, how a
 * response is judged, and the results.
 */
final class ReplayPanel extends JPanel {

    private static final DateTimeFormatter CLOCK =
            DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneOffset.UTC);
    private static final Color RED = new Color(0xE0, 0x3C, 0x31);
    private static final Color AMBER = new Color(0xE8, 0x8A, 0x1A);
    private static final Color GREEN = new Color(0x2E, 0x9E, 0x4F);

    private final MontoyaApi api;
    private final Config config;
    private final TokenStore store;
    private final ForgeTab tab;

    private final Model model = new Model();
    private final JTable table = new JTable(model);
    private final JTextArea summaryText = new JTextArea();
    private final JTabbedPane messageTabs = new JTabbedPane();
    private final MessagePair subjectPair;
    private final MessagePair replayPair;
    private final MessagePair unauthPair;
    private final JTextArea patterns = new JTextArea(10, 76);
    private final JLabel summary = new JLabel(" ");
    private final JLabel pairing = new JLabel(" ");
    private final JCheckBox flaggedOnly = new JCheckBox("Show flagged only", false);
    private Replayer replayer;
    private Replayer.Row shownRow;

    ReplayPanel(MontoyaApi api, Config config, TokenStore store, ForgeTab tab) {
        super(new BorderLayout(0, 6));
        this.api = api;
        this.config = config;
        this.store = store;
        this.tab = tab;
        this.subjectPair = new MessagePair(api, true);
        this.replayPair = new MessagePair(api, true);
        this.unauthPair = new MessagePair(api, true);

        add(header(), BorderLayout.NORTH);
        add(centre(), BorderLayout.CENTER);
        add(summary, BorderLayout.SOUTH);
    }

    void wire(Replayer replayer) {
        this.replayer = replayer;
    }

    private JPanel header() {
        JPanel outer = new JPanel();
        outer.setLayout(new BoxLayout(outer, BoxLayout.Y_AXIS));
        outer.setBorder(BorderFactory.createTitledBorder("Shadow replay"));

        JPanel row1 = row();
        JCheckBox enable = new JCheckBox("Enable shadow replay", config.replayEnabled);
        enable.addActionListener(e -> {
            config.replayEnabled = enable.isSelected();
            tab.log("shadow replay " + (config.replayEnabled ? "ENABLED" : "disabled"));
        });
        row1.add(enable);
        row1.add(new JLabel("   watching:"));
        for (ToolType t : new ToolType[]{ToolType.PROXY, ToolType.REPEATER, ToolType.SCANNER}) {
            JCheckBox box = new JCheckBox(t.toolName(), config.replaysFrom(t));
            box.addActionListener(e -> config.setReplayTool(t, box.isSelected()));
            row1.add(box);
        }
        JCheckBox safe = new JCheckBox("Safe methods only", config.replaySafeMethodsOnly);
        safe.addActionListener(e -> {
            config.replaySafeMethodsOnly = safe.isSelected();
            config.save();
            if (!config.replaySafeMethodsOnly) {
                tab.log("WARNING: shadow replay will now re-send POST, PUT, PATCH and DELETE "
                        + "as another identity. State-changing requests will fire twice.");
            }
        });
        row1.add(safe);
        JCheckBox dedupe = new JCheckBox("Each request shape once", config.replayDedupe);
        dedupe.addActionListener(e -> {
            config.replayDedupe = dedupe.isSelected();
            config.save();
        });
        row1.add(dedupe);
        outer.add(row1);

        pairing.setFont(pairing.getFont().deriveFont(Font.BOLD));
        JPanel row2 = row();
        row2.add(pairing);
        outer.add(row2);

        JPanel row3 = row();
        JCheckBox probe = new JCheckBox("Also send each request with no credentials",
                config.probeUnauthenticated);
        probe.addActionListener(e -> {
            config.probeUnauthenticated = probe.isSelected();
            config.save();
            tab.log("unauthenticated probe " + (config.probeUnauthenticated ? "on" : "off")
                    + (config.probeUnauthenticated
                    ? " - this is what tells a missing check apart from a public endpoint"
                    : ""));
        });
        row3.add(probe);
        row3.add(new JLabel("   Enforced for statuses:"));
        JTextField statuses = new JTextField(config.enforcedStatusesText(), 10);
        statuses.addActionListener(e -> {
            config.setEnforcedStatuses(statuses.getText());
            statuses.setText(config.enforcedStatusesText());
            tab.log("statuses treated as enforcement: " + config.enforcedStatusesText());
        });
        row3.add(statuses);
        row3.add(new JLabel("   Identical at or above"));
        JTextField same = new JTextField(pct(config.sameThreshold), 4);
        same.addActionListener(e -> {
            config.sameThreshold = parsePct(same.getText(), config.sameThreshold);
            same.setText(pct(config.sameThreshold));
            config.save();
        });
        row3.add(same);
        row3.add(new JLabel("%   near at or above"));
        JTextField near = new JTextField(pct(config.nearThreshold), 4);
        near.addActionListener(e -> {
            config.nearThreshold = parsePct(near.getText(), config.nearThreshold);
            near.setText(pct(config.nearThreshold));
            config.save();
        });
        row3.add(near);
        row3.add(new JLabel("%   (press Enter to apply)"));
        JButton edit = new JButton("Denial patterns\u2026");
        edit.addActionListener(e -> showPatternDialog());
        row3.add(edit);
        outer.add(row3);
        return outer;
    }

    /** The regex list is long and rarely touched, so it lives in a dialog. */
    private void showPatternDialog() {
        patterns.setText(config.enforcementPatternsText());
        patterns.setLineWrap(false);
        JPanel content = new JPanel(new BorderLayout(0, 6));
        content.add(new JLabel("Treat the other role's response as a denial when it matches any "
                + "of these (one regex per line, case insensitive):"), BorderLayout.NORTH);
        JScrollPane scroll = new JScrollPane(patterns);
        scroll.setPreferredSize(new Dimension(620, 220));
        content.add(scroll, BorderLayout.CENTER);
        JPanel footer = new JPanel(new BorderLayout(8, 0));
        footer.add(new JLabel("A confirmed leak always outranks a match here, so a page that "
                + "both refuses and leaks is never filed as enforced."), BorderLayout.CENTER);
        JButton defaults = new JButton("Restore defaults");
        defaults.addActionListener(e -> patterns.setText(Config.DEFAULT_ENFORCEMENT));
        footer.add(defaults, BorderLayout.EAST);
        content.add(footer, BorderLayout.SOUTH);

        int choice = JOptionPane.showConfirmDialog(this, content, "Denial patterns",
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
        if (choice != JOptionPane.OK_OPTION) {
            return;
        }
        List<String> bad = config.setEnforcementPatterns(patterns.getText());
        tab.log(bad.isEmpty()
                ? "denial patterns updated (" + config.enforcementPatterns().size() + ")"
                : "denial patterns updated, but these would not compile and were dropped: "
                        + String.join(" | ", bad));
    }

    private Component centre() {
        table.setAutoResizeMode(JTable.AUTO_RESIZE_SUBSEQUENT_COLUMNS);
        table.setFillsViewportHeight(true);
        int[] widths = {66, 56, 250, 120, 120, 100, 100, 70, 60, 230};
        for (int i = 0; i < widths.length && i < table.getColumnCount(); i++) {
            TableColumn c = table.getColumnModel().getColumn(i);
            c.setPreferredWidth(widths[i]);
        }
        table.setDefaultRenderer(Object.class, new VerdictRenderer());
        table.getSelectionModel().addListSelectionListener(e -> showDetail());

        summaryText.setEditable(false);
        summaryText.setLineWrap(true);
        summaryText.setWrapStyleWord(true);
        summaryText.setBorder(BorderFactory.createEmptyBorder(6, 8, 6, 8));

        messageTabs.addTab("Summary", new JScrollPane(summaryText));
        messageTabs.addTab("1 \u00b7 Subject", subjectPair);
        messageTabs.addTab("2 \u00b7 Other role", replayPair);
        messageTabs.addTab("3 \u00b7 No credentials", unauthPair);

        JPanel top = new JPanel(new BorderLayout(0, 4));
        top.add(new JScrollPane(table), BorderLayout.CENTER);
        top.add(buttons(), BorderLayout.SOUTH);

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, top, messageTabs);
        split.setResizeWeight(0.45);
        return split;
    }

    private JPanel buttons() {
        JPanel p = row();
        flaggedOnly.addActionListener(e -> reload());
        p.add(flaggedOnly);
        p.add(new JLabel("    Send to Repeater:"));
        p.add(button("other role", () -> {
            Replayer.Row row = selected();
            if (row != null) {
                toRepeater(row.replayed, "as " + Jwt.trim(row.as, 18));
            }
        }));
        p.add(button("subject", () -> {
            Replayer.Row row = selected();
            if (row != null) {
                toRepeater(row.originalPair, "subject");
            }
        }));
        p.add(button("no credentials", () -> {
            Replayer.Row row = selected();
            if (row == null) {
                return;
            }
            if (row.unauthenticated == null) {
                tab.log("that row has no unauthenticated probe: either it is switched off, or "
                        + "the request carried a token somewhere the probe could not remove");
                return;
            }
            toRepeater(row.unauthenticated, "no creds");
        }));
        p.add(button("Clear results", () -> {
            if (replayer != null) {
                replayer.clearRows();
            }
        }));
        p.add(button("Replay everything again", () -> {
            if (replayer != null) {
                replayer.clearSeen();
                tab.log("replay history cleared: previously seen requests will be replayed again");
            }
        }));
        return p;
    }

    private void toRepeater(HttpRequestResponse rr, String name) {
        if (rr != null && rr.request() != null) {
            api.repeater().sendToRepeater(rr.request(), name);
        }
    }

    private Replayer.Row selected() {
        int r = table.getSelectedRow();
        return r >= 0 && r < model.rows.size() ? model.rows.get(r) : null;
    }

    private void showDetail() {
        Replayer.Row row = selected();
        if (row == null || row == shownRow) {
            return; // refilling the editors would reset the reader's scroll and search
        }
        shownRow = row;
        String search = row.leaked.isEmpty() ? "" : row.leaked.iterator().next();

        StringBuilder sb = new StringBuilder();
        sb.append(row.method).append(' ').append(row.path).append("\n\n");
        sb.append("verdict              ").append(row.verdict.text).append('\n');
        sb.append("session under test   ").append(row.subject).append('\n');
        sb.append("replayed as          ").append(row.as).append("\n\n");
        for (String reason : row.detail.split("\n")) {
            sb.append("  \u00b7 ").append(reason).append('\n');
        }
        String advice = advice(row);
        if (!advice.isEmpty()) {
            sb.append('\n').append(advice).append('\n');
        }
        sb.append("\nThe three messages are on the tabs above.");
        if (!search.isEmpty()) {
            sb.append(" The other role's response opens with \"").append(Jwt.trim(search, 48))
                    .append("\" already in the search box.");
        }
        summaryText.setText(sb.toString());
        summaryText.setCaretPosition(0);

        messageTabs.setTitleAt(1, "1 \u00b7 " + Jwt.trim(row.subject, 30));
        messageTabs.setTitleAt(2, "2 \u00b7 as " + Jwt.trim(row.as, 30));
        subjectPair.set(row.originalPair, search);
        replayPair.set(row.replayed, search);
        if (row.unauthenticated == null) {
            unauthPair.clear(config.probeUnauthenticated
                    ? "No unauthenticated probe for this request: it carried a token somewhere "
                            + "that could not be stripped, so the result would not have meant "
                            + "anything."
                    : "The unauthenticated probe is switched off.");
        } else {
            unauthPair.set(row.unauthenticated, search);
        }
    }

    /** The one or two sentences that stop a verdict being over-read. */
    private static String advice(Replayer.Row row) {
        switch (row.verdict) {
            case LEAK:
                return "This is the strong signal: values that identify the session under test, "
                        + "and not the role it was replayed as, came back in the other role's "
                        + "response. Check they are really the subject's and not shared page "
                        + "furniture, then report it.";
            case SAME:
            case NEAR:
                return "Similarity is a prompt, not a finding. Two users of the same page "
                        + "template score high even when the data is correctly scoped. Read the "
                        + "bodies, and if the subject's token carries no identifying claim, test "
                        + "an endpoint that echoes one.";
            case PUBLIC:
                return "The endpoint answered with no credentials at all, so comparing the two "
                        + "roles proves nothing here. The missing authentication may itself be "
                        + "the finding.";
            case SCOPED:
                return "The other role was served its own data. This is what a working "
                        + "authorisation check looks like.";
            default:
                return "";
        }
    }

    void reload() {
        if (replayer == null) {
            return;
        }
        List<Replayer.Row> all = replayer.rows();
        List<Replayer.Row> shown = new ArrayList<>();
        int flagged = 0;
        for (Replayer.Row row : all) {
            if (row.verdict.flagged()) {
                flagged++;
            }
            if (!flaggedOnly.isSelected() || row.verdict.flagged()) {
                shown.add(row);
            }
        }
        if (!table.isEditing()) {
            model.reload(shown);
        }

        List<TokenStore.Entry> subjects = store.subjects();
        List<TokenStore.Entry> attackers = store.replayTargets();
        pairing.setText(describe(subjects, attackers));
        pairing.setForeground(attackers.isEmpty() ? AMBER : table.getForeground());

        StringBuilder sb = new StringBuilder("  ");
        sb.append(all.size()).append(" result(s), ").append(flagged).append(" flagged");
        sb.append(",  ").append(replayer.queued()).append(" queued");
        if (replayer.droppedCount() > 0) {
            sb.append(",  ").append(replayer.droppedCount()).append(" dropped");
        }
        if (!config.replayEnabled) {
            sb.append("   -   shadow replay is disabled");
        }
        summary.setText(sb.toString());
    }

    private String describe(List<TokenStore.Entry> subjects, List<TokenStore.Entry> attackers) {
        if (attackers.isEmpty()) {
            return "Nothing to replay as. On the Identities tab, tick 'Replay as' for the role "
                    + "you want requests re-sent as, and 'Test' for the session whose requests "
                    + "should be tested.";
        }
        String testing = subjects.isEmpty()
                ? "every session that carries a known token"
                : join(subjects);
        return "Testing " + testing + "   ->   replayed as " + join(attackers)
                + (subjects.isEmpty()
                ? "   (tick 'Test' on the Identities tab to narrow this down)" : "");
    }

    private static String join(List<TokenStore.Entry> entries) {
        List<String> names = new ArrayList<>();
        for (TokenStore.Entry e : entries) {
            names.add(e.name());
        }
        return String.join(", ", names);
    }

    private static String pct(double value) {
        return String.valueOf((int) Math.round(value * 100));
    }

    private static double parsePct(String text, double fallback) {
        try {
            int v = Integer.parseInt(text.trim());
            return Math.min(100, Math.max(1, v)) / 100.0;
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static JPanel row() {
        return new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 2));
    }

    private static JButton button(String label, Runnable action) {
        JButton b = new JButton(label);
        b.addActionListener(e -> action.run());
        return b;
    }

    /** Colours a row by verdict so the interesting ones do not need reading. */
    private final class VerdictRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable t, Object value, boolean selected,
                                                       boolean focused, int row, int column) {
            Component c = super.getTableCellRendererComponent(t, value, selected, focused,
                    row, column);
            c.setFont(c.getFont().deriveFont(Font.PLAIN));
            if (selected || row >= model.rows.size()) {
                return c;
            }
            switch (model.rows.get(row).verdict) {
                case LEAK:
                    c.setForeground(RED);
                    c.setFont(c.getFont().deriveFont(Font.BOLD));
                    break;
                case SAME:
                    c.setForeground(RED);
                    break;
                case NEAR:
                case PUBLIC:
                    c.setForeground(AMBER);
                    break;
                case ENFORCED:
                case SCOPED:
                    c.setForeground(GREEN);
                    break;
                default:
                    c.setForeground(t.getForeground());
            }
            return c;
        }
    }

    private final class Model extends AbstractTableModel {

        private final String[] columns = {"Time", "Method", "Path", "Session under test",
                "Replayed as", "Subject", "Other role", "No creds", "Similar", "Verdict"};
        private List<Replayer.Row> rows = new ArrayList<>();

        void reload(List<Replayer.Row> fresh) {
            int before = rows.size();
            rows = fresh;
            if (before == rows.size()) {
                if (!rows.isEmpty()) {
                    fireTableRowsUpdated(0, rows.size() - 1);
                }
            } else {
                fireTableDataChanged();
            }
        }

        @Override
        public int getRowCount() {
            return rows.size();
        }

        @Override
        public int getColumnCount() {
            return columns.length;
        }

        @Override
        public String getColumnName(int column) {
            return columns[column];
        }

        @Override
        public Object getValueAt(int r, int c) {
            if (r >= rows.size()) {
                return "";
            }
            Replayer.Row row = rows.get(r);
            switch (c) {
                case 0: return CLOCK.format(Instant.ofEpochMilli(row.time));
                case 1: return row.method;
                case 2: return row.path;
                case 3: return row.subject;
                case 4: return row.as;
                case 5: return row.originalStatus + " · " + row.originalLength;
                case 6: return row.replayStatus + " · " + row.replayLength;
                case 7: return row.unauthStatus == null ? "-" : String.valueOf(row.unauthStatus);
                case 8: return Math.round(row.similarity * 100) + "%";
                case 9: return row.verdict.text;
                default: return "";
            }
        }
    }
}
