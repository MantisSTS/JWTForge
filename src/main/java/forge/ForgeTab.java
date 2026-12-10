package forge;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ToolType;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.TableColumn;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.FlowLayout;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.atomic.AtomicBoolean;

/** The "JWT Forge" suite tab. */
final class ForgeTab extends JPanel {

    private static final DateTimeFormatter CLOCK =
            DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneOffset.UTC);
    private static final Color ALERT = new Color(0xE8, 0x8A, 0x1A);

    private final MontoyaApi api;
    private final Config config;
    private final TokenStore store;

    private final Model model = new Model();
    private final JTable table = new JTable(model);
    private final JTextArea detail = new JTextArea();
    private final JTextArea claimsText = new JTextArea();
    private final JTextArea tokenText = new JTextArea();
    private final JTabbedPane detailTabs = new JTabbedPane();
    private MessagePair keepalivePair;
    private final JTextArea logArea = new JTextArea();
    private final JLabel banner = new JLabel(" ");
    private final JLabel status = new JLabel(" ");
    private final JTabbedPane tabs = new JTabbedPane();
    private final SwapPanel swapPanel;
    private final ReplayPanel replayPanel;
    private final AtomicBoolean dirty = new AtomicBoolean(true);

    private int lastIdentityCount = -1;
    private String shownIdentity;
    private Object shownRefreshRequest;
    private Replayer replayer;
    private CookieTracker cookies;

    ForgeTab(MontoyaApi api, Config config, TokenStore store) {
        super(new BorderLayout(0, 4));
        this.api = api;
        this.config = config;
        this.store = store;
        this.swapPanel = new SwapPanel(config, store, this);
        this.replayPanel = new ReplayPanel(api, config, store, this);
        this.keepalivePair = new MessagePair(api, false);

        banner.setBorder(BorderFactory.createEmptyBorder(4, 8, 4, 8));
        banner.setFont(banner.getFont().deriveFont(Font.BOLD));

        tabs.addTab("Identities", identities());
        tabs.addTab("Role swapping", swapPanel);
        tabs.addTab("Access control", replayPanel);
        tabs.addTab("Activity", new JScrollPane(logArea));

        add(banner, BorderLayout.NORTH);
        add(tabs, BorderLayout.CENTER);
        add(status, BorderLayout.SOUTH);

        store.onChange(() -> dirty.set(true));
        logArea.setEditable(false);
        setPreferredSize(new Dimension(1200, 740));

        // One timer drives the countdowns and any pending refresh, so the HTTP and
        // keepalive threads never touch Swing.
        new Timer(1000, e -> tick()).start();
        api.userInterface().applyThemeToComponent(this);
    }

    void wire(CookieTracker cookies) {
        this.cookies = cookies;
    }

    void wire(Replayer replayer) {
        this.replayer = replayer;
        replayPanel.wire(replayer);
        replayer.onChange(() -> dirty.set(true));
    }

    void showReplayTab() {
        SwingUtilities.invokeLater(() -> tabs.setSelectedIndex(2));
    }

    void showIdentitiesTab() {
        SwingUtilities.invokeLater(() -> tabs.setSelectedIndex(0));
    }

    void log(String line) {
        String stamped = CLOCK.format(Instant.now()) + "  " + line;
        SwingUtilities.invokeLater(() -> {
            logArea.append(stamped + "\n");
            if (logArea.getLineCount() > 4000) {
                try {
                    logArea.replaceRange("", 0, logArea.getLineEndOffset(1000));
                } catch (Exception ignored) {
                    logArea.setText("");
                }
            }
            logArea.setCaretPosition(logArea.getDocument().getLength());
        });
    }

    private void tick() {
        List<TokenStore.Entry> entries = store.entries();
        boolean changed = dirty.getAndSet(false);
        if (!table.isEditing()) {
            if (changed) {
                model.reload(entries);
            } else {
                model.touch();
            }
        }
        if (entries.size() != lastIdentityCount) {
            lastIdentityCount = entries.size();
            swapPanel.refreshChoices();
        } else {
            swapPanel.reload();
        }
        replayPanel.reload();

        int selected = table.getSelectedRow();
        if (selected >= 0 && selected < model.rows.size()) {
            showDetail(model.rows.get(selected));
        }
        updateBanner(entries);
    }

    private void updateBanner(List<TokenStore.Entry> entries) {
        List<String> warnings = new ArrayList<>();
        if (!config.enabled) {
            warnings.add("JWT Forge is switched off");
        }
        if (config.swapActive()) {
            List<String> as = new ArrayList<>();
            for (SwapRule r : config.swapRules()) {
                if (r.enabled && r.to != null) {
                    as.add(store.name(r.to));
                }
            }
            warnings.add("ROLE SWAPPING IS LIVE: requests are being sent as "
                    + String.join(", ", as));
        }
        List<TokenStore.Entry> attackers = store.replayTargets();
        if (config.replayEnabled && !attackers.isEmpty()) {
            List<String> names = new ArrayList<>();
            for (TokenStore.Entry e : attackers) {
                names.add(e.name());
            }
            List<TokenStore.Entry> subjects = store.subjects();
            String testing = subjects.isEmpty() ? "any session" : names(subjects);
            warnings.add("shadow replay is live: " + testing + " replayed as "
                    + String.join(", ", names)
                    + (config.replaySafeMethodsOnly ? " (safe methods only)" : " (ALL METHODS)"));
        }
        int keeping = 0;
        for (TokenStore.Entry e : entries) {
            if (e.keepAlive) {
                keeping++;
            }
        }
        if (keeping > 0) {
            warnings.add("keeping " + keeping + " session(s) alive in the background");
        }
        if (warnings.isEmpty()) {
            banner.setText("Learning tokens. Refreshing stale ones in place. "
                    + "Nothing else is altering or generating traffic.");
            banner.setForeground(table.getForeground());
        } else {
            banner.setText(String.join("   |   ", warnings));
            banner.setForeground(ALERT);
        }
        status.setText("  " + store.size() + " identities tracked");
    }

    private static String names(List<TokenStore.Entry> entries) {
        List<String> out = new ArrayList<>();
        for (TokenStore.Entry e : entries) {
            out.add(e.name());
        }
        return String.join(", ", out);
    }

    private JPanel identities() {
        JPanel panel = new JPanel(new BorderLayout(0, 6));
        panel.add(settings(), BorderLayout.NORTH);

        table.setAutoResizeMode(JTable.AUTO_RESIZE_SUBSEQUENT_COLUMNS);
        table.setFillsViewportHeight(true);
        int[] widths = {120, 220, 140, 55, 75, 70, 150, 175, 48, 70, 55, 48, 48, 55, 120};
        for (int i = 0; i < widths.length && i < table.getColumnCount(); i++) {
            TableColumn c = table.getColumnModel().getColumn(i);
            c.setPreferredWidth(widths[i]);
        }
        table.getSelectionModel().addListSelectionListener(e -> {
            int r = table.getSelectedRow();
            if (r >= 0 && r < model.rows.size()) {
                showDetail(model.rows.get(r));
            }
        });

        for (JTextArea area : new JTextArea[]{detail, claimsText, tokenText}) {
            area.setEditable(false);
            area.setBorder(BorderFactory.createEmptyBorder(6, 8, 6, 8));
        }
        detail.setLineWrap(true);
        detail.setWrapStyleWord(true);
        tokenText.setLineWrap(true);

        detailTabs.addTab("Summary", new JScrollPane(detail));
        detailTabs.addTab("Claims", new JScrollPane(claimsText));
        detailTabs.addTab("Token", new JScrollPane(tokenText));
        detailTabs.addTab("Keepalive request", keepalivePair);

        JPanel top = new JPanel(new BorderLayout(0, 4));
        top.add(new JScrollPane(table), BorderLayout.CENTER);
        top.add(actions(), BorderLayout.SOUTH);

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, top, detailTabs);
        split.setResizeWeight(0.55);
        panel.add(split, BorderLayout.CENTER);
        return panel;
    }

    private JPanel settings() {
        JPanel outer = new JPanel();
        outer.setLayout(new BoxLayout(outer, BoxLayout.Y_AXIS));
        outer.setBorder(BorderFactory.createTitledBorder("Refreshing"));

        JPanel row1 = row();
        row1.add(check("Enabled", config.enabled, v -> {
            config.enabled = v;
            config.save();
        }));
        row1.add(check("In-scope traffic only", config.onlyInScope, v -> {
            config.onlyInScope = v;
            config.save();
        }));
        row1.add(check("Highlight and annotate altered requests", config.annotate, v -> {
            config.annotate = v;
            config.save();
        }));
        row1.add(check("Learn tokens from responses", config.learnFromResponses, v -> {
            config.learnFromResponses = v;
            config.save();
        }));
        outer.add(row1);

        JPanel row2 = row();
        row2.add(new JLabel("Refresh stale tokens in:"));
        for (ToolType t : new ToolType[]{ToolType.PROXY, ToolType.REPEATER, ToolType.INTRUDER,
                ToolType.SCANNER, ToolType.EXTENSIONS}) {
            row2.add(check(t.toolName(), config.rewritesIn(t), v -> config.setRewrite(t, v)));
        }
        row2.add(new JLabel("      Learn from requests in:"));
        for (ToolType t : new ToolType[]{ToolType.PROXY, ToolType.REPEATER, ToolType.INTRUDER}) {
            row2.add(check(t.toolName(), config.learnsFrom(t), v -> config.setLearn(t, v)));
        }
        outer.add(row2);

        JPanel row3 = row();
        row3.add(new JLabel("Claims ignored when matching identities:"));
        JTextField claims = new JTextField(config.volatileClaimsText(), 52);
        row3.add(claims);
        JButton apply = new JButton("Apply");
        apply.addActionListener(e -> {
            config.setVolatileClaims(claims.getText());
            store.clear();
            config.clearSwapRules();
            log("identity claims updated; store and swap rules cleared");
        });
        JButton defaults = new JButton("Defaults");
        defaults.addActionListener(e -> {
            config.setVolatileClaims(String.join(",", Config.DEFAULT_VOLATILE));
            claims.setText(config.volatileClaimsText());
            store.clear();
            config.clearSwapRules();
            log("identity claims reset to defaults; store and swap rules cleared");
        });
        row3.add(apply);
        row3.add(defaults);
        row3.add(new JLabel("   Keepalive fires when a token has"));
        JTextField lead = new JTextField(String.valueOf(config.keepAliveLeadSeconds), 4);
        lead.addActionListener(e -> {
            try {
                config.keepAliveLeadSeconds = Math.max(5, Integer.parseInt(lead.getText().trim()));
                config.save();
                log("keepalive lead time set to " + config.keepAliveLeadSeconds + "s");
            } catch (NumberFormatException ignored) {
                lead.setText(String.valueOf(config.keepAliveLeadSeconds));
            }
        });
        row3.add(lead);
        row3.add(new JLabel("seconds left"));
        JCheckBox track = check("follow bound session cookies", config.trackCookies, v -> {
            config.trackCookies = v;
            config.save();
        });
        track.setToolTipText("Opaque session cookies you have bound with 'JWT Forge: track "
                + "cookie as session'. Nothing is followed until you bind one.");
        row3.add(track);
        JCheckBox jar = check("take cookies from Burp's cookie jar",
                config.keepAliveUseCookieJar, v -> {
                    config.keepAliveUseCookieJar = v;
                    config.save();
                });
        jar.setToolTipText("Sends the newest value the jar holds for each cookie the stored "
                + "refresh request carries.");
        row3.add(jar);
        JCheckBox put = check("store cookies it sets back", config.keepAliveStoreCookies, v -> {
            config.keepAliveStoreCookies = v;
            config.save();
        });
        put.setToolTipText("Burp's cookie jar does not watch extension traffic, so without this "
                + "a rotated refresh cookie is lost and the next keepalive replays a spent one.");
        row3.add(put);
        JCheckBox follow = check("follow re-issued claims", config.keepAliveFollowReissue, v -> {
            config.keepAliveFollowReissue = v;
            config.save();
        });
        follow.setToolTipText("A re-issued token sometimes drops a claim such as amr or acr, "
                + "which changes its identity fingerprint. Same subject and same kind of token "
                + "means the session carries on here.");
        row3.add(follow);
        outer.add(row3);
        return outer;
    }

    private JPanel actions() {
        JPanel p = row();
        p.add(button("Copy freshest value", () -> selected(e -> copy(e.credential.raw()))));
        p.add(button("Copy header", () -> selected(e -> {
            SessionCookie cookie = e.cookie();
            copy(cookie != null ? "Cookie: " + cookie.pair()
                    : "Authorization: Bearer " + e.credential.raw());
        })));
        p.add(button("Marker values...", () -> selected(this::editMarkers)));
        p.add(button("Send keepalive now", () -> selected(e -> {
            if (e.refreshRequest == null) {
                log("no keepalive request known for " + e.name() + ": right-click the login or "
                        + "refresh request in Proxy history and use 'JWT Forge: use as keepalive "
                        + "request for'");
                return;
            }
            e.lastKeepAliveMs = 0;
            e.keepAlive = true;
            e.keepAliveFailures = 0;
            log("keepalive for " + e.name() + " will fire within 5 seconds");
        })));
        p.add(button("Forget identity", () -> selected(e -> store.forget(e.identity))));
        p.add(Box.createHorizontalStrut(16));
        p.add(button("Clear all", () -> {
            store.clear();
            config.clearSwapRules();
        }));
        p.add(button("Clear log", () -> logArea.setText("")));
        return p;
    }

    /**
     * Lets the operator type the values that identify a session whose credential carries
     * no claims. Without them, leak detection on an opaque cookie session can only
     * compare similarity, and a response full of somebody else's data looks like a match.
     */
    private void editMarkers(TokenStore.Entry entry) {
        SessionCookie cookie = entry.cookie();
        if (cookie == null) {
            log(entry.name() + " is a JWT session: its identifying values come from its own "
                    + "claims, so there is nothing to type in here.");
            return;
        }
        JTextArea area = new JTextArea(String.join("\n", cookie.markers()), 8, 40);
        area.setLineWrap(true);
        JPanel panel = new JPanel(new BorderLayout(8, 8));
        panel.add(new JLabel("<html>One value per line: this user's name, email, record id, "
                + "anything a page would render for them.<br>An opaque cookie says nothing "
                + "about who it belongs to, so these are what make a leak<br>provable rather "
                + "than merely similar. Values shared with the other role are ignored."
                + "</html>"), BorderLayout.NORTH);
        panel.add(new JScrollPane(area), BorderLayout.CENTER);

        int choice = JOptionPane.showConfirmDialog(this, panel,
                "Identifying values for " + entry.name(), JOptionPane.OK_CANCEL_OPTION,
                JOptionPane.PLAIN_MESSAGE);
        if (choice != JOptionPane.OK_OPTION) {
            return;
        }
        Set<String> values = new java.util.LinkedHashSet<>();
        for (String line : area.getText().split("\n")) {
            if (!line.isBlank()) {
                values.add(line.trim());
            }
        }
        cookie.clearMarkers();
        cookie.addMarkers(values);
        log(values.isEmpty()
                ? "cleared the identifying values for " + entry.name()
                        + ": leak detection for this session is back to similarity only"
                : "identifying values for " + entry.name() + ": " + String.join(", ", values));
        dirty.set(true);
    }

    private void selected(java.util.function.Consumer<TokenStore.Entry> action) {
        int r = table.getSelectedRow();
        if (r < 0 || r >= model.rows.size()) {
            return;
        }
        action.accept(model.rows.get(r));
    }

    private void copy(String text) {
        Toolkit.getDefaultToolkit().getSystemClipboard()
                .setContents(new StringSelection(text), null);
        status.setText("  copied " + text.length() + " characters to the clipboard");
    }

    private void showDetail(TokenStore.Entry entry) {
        Credential credential = entry.credential;
        Jwt jwt = entry.jwt();
        SessionCookie cookie = entry.cookie();
        Set<String> volatileClaims = config.volatileClaims();

        StringBuilder sb = new StringBuilder();
        line(sb, "role name", entry.name()
                + (entry.alias == null || entry.alias.isBlank()
                ? "   (edit the Role column to name it)" : ""));
        if (jwt != null) {
            line(sb, "algorithm", jwt.alg
                    + (jwt.header.get("kid") == null ? "" : "   kid " + jwt.header.get("kid")));
            line(sb, "issued", stamp(jwt.iat));
            line(sb, "not before", stamp(jwt.nbf));
        } else if (cookie != null) {
            line(sb, "credential", "opaque session cookie");
            line(sb, "cookie", cookie.name + " on " + cookie.host);
            line(sb, "bound as", cookie.owner);
        }
        Long left = credential.secondsLeft();
        Long expiresAt = credential.expiresAt();
        line(sb, "expires", (expiresAt == null
                ? (jwt == null ? "not stated by Set-Cookie: an idle timeout cannot be seen "
                        + "from outside, so keepalive runs on a fixed interval" : "no expiry")
                : stamp(expiresAt)) + (left == null ? ""
                : left >= 0 ? "   (" + left + "s left)" : "   (EXPIRED " + (-left) + "s ago)"));
        line(sb, "last seen in", entry.source);
        line(sb, "counters", "seen " + entry.seen.get() + "   refreshed "
                + entry.refreshes.get() + "   substituted " + entry.swaps.get()
                + "   keepalives " + entry.keepAlives.get()
                + (entry.pinned ? "   PINNED" : ""));

        sb.append('\n');
        String testRole = entry.testSubject && entry.replayAs
                ? "session under test, and also replayed as"
                : entry.testSubject ? "session under test"
                : entry.replayAs ? "the other role: requests are replayed as this" : "none";
        line(sb, "access control test", testRole);
        Set<String> markers = Markers.of(credential);
        line(sb, "identifying values", markers.isEmpty()
                ? (cookie != null
                    ? "none - an opaque cookie names nobody, so use 'Marker values...' to say "
                            + "what identifies this user, or a leak can only look similar"
                    : "none - a leak could not be detected from response content for this "
                            + "identity")
                : String.join(", ", markers));

        sb.append('\n');
        line(sb, "keepalive", entry.keepAlive ? "on" : "off");
        line(sb, "keepalive via", entry.refreshRequest == null
                ? "no refresh request detected yet" : entry.refreshRequestSummary());
        if (!entry.keepAliveStatus.isBlank()) {
            line(sb, "keepalive status", entry.keepAliveStatus);
        }
        setIfChanged(detail, sb.toString());

        StringBuilder claims = new StringBuilder();
        if (jwt == null) {
            claims.append("This session is followed by an opaque cookie, which has no claims "
                    + "to read.\n\nIts identity is the host, the cookie name and the name you "
                    + "gave it, so it survives\nevery rotation of the value. A new value is "
                    + "credited to this session when the request\nthat earned it was carrying "
                    + "the value we already held.\n\n");
            claims.append("identity key\n  ").append(entry.identity).append('\n');
            setIfChanged(claimsText, claims.toString());
            setIfChanged(tokenText, cookie == null ? "" : cookie.pair());
            showKeepalivePane(entry);
            return;
        }
        claims.append("These claims define the identity. A token matching all of them is "
                + "treated as the same session.\n\n");
        Map<String, Object> sorted = new TreeMap<>(jwt.claims);
        for (Map.Entry<String, Object> e : sorted.entrySet()) {
            if (!volatileClaims.contains(e.getKey().toLowerCase())) {
                claims.append("  ").append(pad(e.getKey())).append(' ')
                        .append(Json.canonical(e.getValue())).append('\n');
            }
        }
        claims.append("\nThese are ignored as volatile, so a refresh still matches.\n\n");
        for (Map.Entry<String, Object> e : sorted.entrySet()) {
            if (volatileClaims.contains(e.getKey().toLowerCase())) {
                claims.append("  ").append(pad(e.getKey())).append(' ')
                        .append(Json.canonical(e.getValue())).append('\n');
            }
        }
        claims.append("\nidentity key\n  ").append(entry.identity).append('\n');
        setIfChanged(claimsText, claims.toString());

        setIfChanged(tokenText, jwt.raw);

        showKeepalivePane(entry);
    }

    /**
     * Fills the keepalive request editor. The detail pane is rebuilt once a second for the
     * countdowns, so the editor is only refilled when it would show something different:
     * otherwise it would reset the reader's scroll position and search every tick.
     */
    private void showKeepalivePane(TokenStore.Entry entry) {
        boolean sameEntry = entry.identity.equals(shownIdentity);
        if (!sameEntry || shownRefreshRequest != entry.refreshRequest) {
            shownIdentity = entry.identity;
            shownRefreshRequest = entry.refreshRequest;
            if (entry.refreshRequest == null) {
                keepalivePair.clear("No refresh request has been detected for this identity "
                        + "yet.\n\nForge nominates the request whose response produced a newer "
                        + "credential. If it has not seen one, right-click the login or refresh "
                        + "request in Proxy history and choose 'JWT Forge: use as keepalive "
                        + "request for'.");
            } else {
                keepalivePair.setRequest(entry.refreshRequest, null);
            }
        }
    }

    private static void line(StringBuilder sb, String label, String value) {
        sb.append(pad(label)).append("  ").append(value).append('\n');
    }

    private static String pad(String label) {
        StringBuilder sb = new StringBuilder(label);
        while (sb.length() < 20) {
            sb.append(' ');
        }
        return sb.toString();
    }

    private static void setIfChanged(JTextArea area, String text) {
        if (!text.equals(area.getText())) {
            area.setText(text);
            area.setCaretPosition(0);
        }
    }

    private static String stamp(Long epoch) {
        if (epoch == null) {
            return "-";
        }
        return DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss'Z'")
                .withZone(ZoneOffset.UTC).format(Instant.ofEpochSecond(epoch));
    }

    private static JPanel row() {
        return new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 2));
    }

    private static JCheckBox check(String label, boolean initial,
                                   java.util.function.Consumer<Boolean> onChange) {
        JCheckBox box = new JCheckBox(label, initial);
        box.addActionListener(e -> onChange.accept(box.isSelected()));
        return box;
    }

    private static JButton button(String label, Runnable action) {
        JButton b = new JButton(label);
        b.addActionListener(e -> action.run());
        return b;
    }

    /** Table of identities, newest sighting first. */
    private final class Model extends AbstractTableModel {

        private final String[] columns = {"Role", "Identity", "Roles / scope", "alg / kind", "Expires in",
                "Keepalive", "Keepalive via", "Keepalive status", "Test", "Replay as", "Pinned",
                "Seen", "Refreshed", "Swapped", "Last source"};
        private List<TokenStore.Entry> rows = new ArrayList<>();

        void reload(List<TokenStore.Entry> fresh) {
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

        void touch() {
            if (!rows.isEmpty()) {
                fireTableRowsUpdated(0, rows.size() - 1);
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
        public Class<?> getColumnClass(int column) {
            return column == 5 || column == 8 || column == 9 || column == 10
                    ? Boolean.class : String.class;
        }

        @Override
        public boolean isCellEditable(int row, int column) {
            return column == 0 || column == 5 || column == 8 || column == 9 || column == 10;
        }

        @Override
        public void setValueAt(Object value, int row, int column) {
            if (row >= rows.size()) {
                return;
            }
            TokenStore.Entry e = rows.get(row);
            boolean on = Boolean.TRUE.equals(value);
            switch (column) {
                case 0:
                    e.alias = value == null ? null : value.toString().trim();
                    log("identity named '" + e.name() + "'");
                    break;
                case 5:
                    if (on && e.refreshRequest == null) {
                        log("cannot keep " + e.name() + " alive yet: no request has been seen "
                                + "whose response produced a new token for it. Right-click the "
                                + "login or refresh request in Proxy history and choose "
                                + "'JWT Forge: use as keepalive request for'.");
                        e.keepAlive = false;
                    } else {
                        e.keepAlive = on;
                        e.keepAliveFailures = 0;
                        log("keepalive " + (on ? "on" : "off") + " for " + e.name()
                                + (on ? ", replaying " + e.refreshRequestSummary()
                                        + " when under " + config.keepAliveLeadSeconds
                                        + "s remain" : ""));
                    }
                    break;
                case 8:
                    e.testSubject = on;
                    log(on
                            ? "testing the session " + e.name() + ": only requests carrying its "
                                    + "token will be shadow replayed"
                            : "no longer restricting the test to " + e.name()
                                    + (store.hasSubjects() ? "" : "; every session with a known "
                                    + "token is now eligible"));
                    break;
                case 9:
                    e.replayAs = on;
                    log("shadow replay " + (on ? "will" : "will no longer") + " re-send requests as "
                            + e.name() + (on && !config.replayEnabled
                            ? " (shadow replay itself is still disabled)" : ""));
                    break;
                case 10:
                    e.pinned = on;
                    log((on ? "pinned " : "unpinned ") + e.name()
                            + (on ? ": it will not be refreshed, nor used to refresh others" : ""));
                    break;
                default:
                    break;
            }
            fireTableRowsUpdated(row, row);
        }

        @Override
        public Object getValueAt(int r, int c) {
            if (r >= rows.size()) {
                return "";
            }
            TokenStore.Entry e = rows.get(r);
            Credential credential = e.credential;
            Jwt jwt = e.jwt();
            switch (c) {
                case 0: return e.alias == null ? "" : e.alias;
                case 1: return credential.label();
                case 2: return credential.roles();
                case 3: return jwt != null ? jwt.alg : credential.kind();
                case 4: {
                    Long left = credential.secondsLeft();
                    if (left == null) {
                        return jwt == null ? "unknown" : "no expiry";
                    }
                    return left >= 0 ? left + "s" : "EXPIRED";
                }
                case 5: return e.keepAlive;
                case 6: return e.refreshRequestSummary();
                case 7: return e.keepAliveStatus;
                case 8: return e.testSubject;
                case 9: return e.replayAs;
                case 10: return e.pinned;
                case 11: return String.valueOf(e.seen.get());
                case 12: return String.valueOf(e.refreshes.get());
                case 13: return String.valueOf(e.swaps.get());
                case 14: return e.source;
                default: return "";
            }
        }
    }
}
