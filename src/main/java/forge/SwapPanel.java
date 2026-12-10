package forge;

import burp.api.montoya.core.ToolType;

import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.DefaultComboBoxModel;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.table.AbstractTableModel;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.util.ArrayList;
import java.util.List;

/** The "Role swapping" tab: explicit rules that send a request as another identity. */
final class SwapPanel extends JPanel {

    /** An identity in a combo box. {@code identity} is null for the catch-all entry. */
    private static final class Choice {
        final String identity;
        final String name;

        Choice(String identity, String name) {
            this.identity = identity;
            this.name = name;
        }

        @Override
        public String toString() {
            return name;
        }
    }

    private static final Choice ANY = new Choice(null, "any identity");

    private final Config config;
    private final TokenStore store;
    private final ForgeTab tab;

    private final Model model = new Model();
    private final JTable table = new JTable(model);
    private final JComboBox<Choice> from = new JComboBox<>();
    private final JComboBox<Choice> to = new JComboBox<>();
    private final JLabel summary = new JLabel(" ");

    SwapPanel(Config config, TokenStore store, ForgeTab tab) {
        super(new BorderLayout(0, 6));
        this.config = config;
        this.store = store;
        this.tab = tab;

        add(header(), BorderLayout.NORTH);
        add(new JScrollPane(table), BorderLayout.CENTER);
        add(footer(), BorderLayout.SOUTH);
        refreshChoices();
    }

    private JPanel header() {
        JPanel outer = new JPanel();
        outer.setLayout(new BoxLayout(outer, BoxLayout.Y_AXIS));

        JPanel row1 = row();
        JCheckBox enable = new JCheckBox("Enable role swapping", config.swapEnabled);
        enable.addActionListener(e -> {
            config.swapEnabled = enable.isSelected();
            config.save();
            tab.log("role swapping " + (config.swapEnabled ? "ENABLED" : "disabled")
                    + " (" + config.swapRules().size() + " rule(s))");
        });
        row1.add(enable);
        row1.add(new JLabel("   applies in:"));
        for (ToolType t : new ToolType[]{ToolType.PROXY, ToolType.REPEATER, ToolType.INTRUDER,
                ToolType.SCANNER}) {
            JCheckBox box = new JCheckBox(t.toolName(), config.swapsIn(t));
            box.addActionListener(e -> config.setSwapTool(t, box.isSelected()));
            row1.add(box);
        }
        outer.add(row1);

        JPanel row2 = row();
        row2.add(new JLabel("Send requests carrying"));
        row2.add(from);
        row2.add(new JLabel("as"));
        row2.add(to);
        JButton add = new JButton("Add rule");
        add.addActionListener(e -> addRule());
        row2.add(add);
        JButton refresh = new JButton("Reload identities");
        refresh.addActionListener(e -> refreshChoices());
        row2.add(refresh);
        outer.add(row2);

        JPanel row3 = row();
        row3.add(new JLabel("Rules are matched most specific first, and are not saved between "
                + "Burp sessions because they name tokens from a live login."));
        outer.add(row3);

        outer.setBorder(BorderFactory.createTitledBorder("Swap rules"));
        return outer;
    }

    private JPanel footer() {
        JPanel p = new JPanel(new BorderLayout(0, 4));
        JPanel buttons = row();
        JButton remove = new JButton("Remove selected");
        remove.addActionListener(e -> {
            int r = table.getSelectedRow();
            if (r >= 0 && r < model.rows.size()) {
                config.removeSwapRule(model.rows.get(r));
                reload();
            }
        });
        JButton clear = new JButton("Remove all");
        clear.addActionListener(e -> {
            config.clearSwapRules();
            reload();
            tab.log("all swap rules removed");
        });
        buttons.add(remove);
        buttons.add(clear);
        p.add(buttons, BorderLayout.NORTH);
        p.add(summary, BorderLayout.SOUTH);
        return p;
    }

    private void addRule() {
        Choice source = (Choice) from.getSelectedItem();
        Choice target = (Choice) to.getSelectedItem();
        if (target == null || target.identity == null) {
            tab.log("cannot add a swap rule: pick the identity to send as");
            return;
        }
        if (source != null && target.identity.equals(source.identity)) {
            tab.log("cannot add a swap rule: source and target are the same identity");
            return;
        }
        config.addSwapRule(new SwapRule(source == null ? null : source.identity, target.identity));
        reload();
        tab.log("swap rule added: " + (source == null ? "any identity" : source.name)
                + " -> sent as " + target.name
                + (config.swapEnabled ? "" : "  (role swapping is still disabled)"));
    }

    /** Rebuilds the combo boxes from the identities currently known. */
    void refreshChoices() {
        List<Choice> sources = new ArrayList<>();
        List<Choice> targets = new ArrayList<>();
        sources.add(ANY);
        for (TokenStore.Entry e : store.entries()) {
            Choice c = new Choice(e.identity, e.name());
            sources.add(c);
            targets.add(c);
        }
        Object keepFrom = from.getSelectedItem();
        Object keepTo = to.getSelectedItem();
        from.setModel(new DefaultComboBoxModel<>(sources.toArray(new Choice[0])));
        to.setModel(new DefaultComboBoxModel<>(targets.toArray(new Choice[0])));
        restore(from, keepFrom);
        restore(to, keepTo);
        reload();
    }

    private static void restore(JComboBox<Choice> box, Object previous) {
        if (!(previous instanceof Choice)) {
            return;
        }
        String identity = ((Choice) previous).identity;
        for (int i = 0; i < box.getItemCount(); i++) {
            Choice c = box.getItemAt(i);
            if (c.identity == null ? identity == null : c.identity.equals(identity)) {
                box.setSelectedIndex(i);
                return;
            }
        }
    }

    void reload() {
        model.reload(new ArrayList<>(config.swapRules()));
        int active = 0;
        for (SwapRule r : config.swapRules()) {
            if (r.enabled) {
                active++;
            }
        }
        summary.setText("  " + active + " active rule(s)"
                + (config.swapEnabled ? "" : "   -   role swapping is disabled"));
    }

    private static JPanel row() {
        return new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 2));
    }

    private final class Model extends AbstractTableModel {

        private final String[] columns = {"On", "Requests carrying", "are sent as", "Swaps"};
        private List<SwapRule> rows = new ArrayList<>();

        void reload(List<SwapRule> fresh) {
            int before = rows.size();
            rows = fresh;
            if (before == rows.size()) {
                if (!rows.isEmpty() && !table.isEditing()) {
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
        public Class<?> getColumnClass(int column) {
            return column == 0 ? Boolean.class : String.class;
        }

        @Override
        public boolean isCellEditable(int row, int column) {
            return column == 0;
        }

        @Override
        public void setValueAt(Object value, int row, int column) {
            if (column == 0 && row < rows.size()) {
                rows.get(row).enabled = Boolean.TRUE.equals(value);
                SwapPanel.this.reload();
            }
        }

        @Override
        public Object getValueAt(int r, int c) {
            if (r >= rows.size()) {
                return "";
            }
            SwapRule rule = rows.get(r);
            switch (c) {
                case 0: return rule.enabled;
                case 1: return rule.from == null ? "any identity" : store.name(rule.from);
                case 2: return store.name(rule.to);
                case 3: return String.valueOf(rule.used);
                default: return "";
            }
        }
    }
}
