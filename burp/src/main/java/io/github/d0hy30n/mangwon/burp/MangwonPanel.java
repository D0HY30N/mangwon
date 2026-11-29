package io.github.d0hy30n.mangwon.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.BurpSuiteEdition;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.persistence.Preferences;
import burp.api.montoya.scanner.AuditConfiguration;
import burp.api.montoya.scanner.BuiltInAuditConfiguration;
import burp.api.montoya.scanner.audit.Audit;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.table.AbstractTableModel;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.GridLayout;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * The "mangwon" tab inside Burp.
 *
 * Nothing here sends traffic to targets on its own: "Send to Repeater" only
 * prepares requests, and the active audit (Burp Professional only) asks for
 * explicit confirmation and only covers targets that are in Burp's scope.
 * Network calls to mangwon run on a background thread; Swing is only
 * touched on the event dispatch thread.
 */
final class MangwonPanel extends JPanel {
    private static final long serialVersionUID = 1L;
    private static final String PREF_URL = "mangwon.url";
    private static final String PREF_TOKEN = "mangwon.token";

    private final transient MontoyaApi api;
    private final transient ExecutorService worker = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "mangwon-client");
        t.setDaemon(true);
        return t;
    });

    private final JTextField urlField = new JTextField(22);
    private final JPasswordField tokenField = new JPasswordField(28);
    private final JComboBox<String> scopeBox = new JComboBox<>();
    private final TargetModel model = new TargetModel();
    private final JTable table = new JTable(model);
    private final JLabel status = SafeTableCellRenderer.disableHtml(new JLabel(" "));
    private final JButton applyButton = new JButton("Apply scope & pin hosts");
    private final JButton repeaterButton = new JButton("Send to Repeater");
    private final JButton auditButton = new JButton("Start active audit (Pro)");

    private transient ApiModel.BurpExport export;
    private volatile boolean pinsVerified;

    MangwonPanel(MontoyaApi api) {
        super(new BorderLayout(0, 6));
        this.api = api;
        setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        Preferences prefs = api.persistence().preferences();
        urlField.setText(orDefault(prefs.getString(PREF_URL), "http://127.0.0.1:7878"));
        tokenField.setText(orDefault(prefs.getString(PREF_TOKEN), ""));

        JButton connect = new JButton("Connect");
        JButton load = new JButton("Load targets");
        JPanel row1 = new JPanel(new FlowLayout(FlowLayout.LEFT));
        row1.add(new JLabel("mangwon serve URL"));
        row1.add(urlField);
        row1.add(new JLabel("Token"));
        row1.add(tokenField);
        row1.add(connect);
        JPanel row2 = new JPanel(new FlowLayout(FlowLayout.LEFT));
        row2.add(new JLabel("Scope"));
        row2.add(scopeBox);
        row2.add(load);
        JPanel top = new JPanel(new GridLayout(2, 1));
        top.add(row1);
        top.add(row2);
        add(top, BorderLayout.NORTH);

        table.setDefaultRenderer(Object.class, new SafeTableCellRenderer());
        table.setDefaultRenderer(Integer.class, new SafeTableCellRenderer());
        table.setAutoCreateRowSorter(true);
        table.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
        SafeTableCellRenderer.disableHtml(table); // also covers the column headers' tooltips
        add(new JScrollPane(table), BorderLayout.CENTER);

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT));
        buttons.add(applyButton);
        buttons.add(repeaterButton);
        buttons.add(auditButton);
        JPanel bottom = new JPanel(new BorderLayout());
        bottom.add(buttons, BorderLayout.NORTH);
        bottom.add(status, BorderLayout.SOUTH);
        add(bottom, BorderLayout.SOUTH);

        boolean pro = api.burpSuite().version().edition() == BurpSuiteEdition.PROFESSIONAL;
        auditButton.setVisible(pro); // Community has no scanner
        setTargetButtons(false);

        connect.addActionListener(e -> connect());
        load.addActionListener(e -> loadTargets());
        applyButton.addActionListener(e -> applyScope());
        repeaterButton.addActionListener(e -> sendToRepeater());
        auditButton.addActionListener(e -> startAudit());
    }

    void shutdown() {
        worker.shutdownNow();
    }

    // ---- actions ------------------------------------------------------------

    private void connect() {
        MangwonClient client;
        try {
            client = client();
        } catch (IllegalArgumentException ex) {
            setStatus(ex.getMessage());
            return;
        }
        Preferences prefs = api.persistence().preferences();
        prefs.setString(PREF_URL, urlField.getText().trim());
        prefs.setString(PREF_TOKEN, new String(tokenField.getPassword()).trim());
        setStatus("Connecting…");
        worker.submit(() -> {
            try {
                List<ApiModel.ScopeSummary> scopes = client.scopes();
                SwingUtilities.invokeLater(() -> {
                    scopeBox.removeAllItems();
                    for (ApiModel.ScopeSummary s : scopes) {
                        scopeBox.addItem(s.name());
                    }
                    setStatus("Connected: " + scopes.size() + " scope(s).");
                });
            } catch (Exception ex) {
                fail("Could not reach mangwon", ex);
            }
        });
    }

    private void loadTargets() {
        String scope = (String) scopeBox.getSelectedItem();
        if (scope == null) {
            setStatus("Connect and pick a scope first.");
            return;
        }
        MangwonClient client;
        try {
            client = client();
        } catch (IllegalArgumentException ex) {
            setStatus(ex.getMessage());
            return;
        }
        setStatus("Loading targets…");
        worker.submit(() -> {
            try {
                ApiModel.BurpExport e = client.burpExport(scope);
                SwingUtilities.invokeLater(() -> {
                    export = e;
                    pinsVerified = false;
                    model.set(e.targets() == null ? List.of() : e.targets());
                    setTargetButtons(!model.rows.isEmpty());
                    auditButton.setEnabled(false); // only after scope and pins are applied
                    setStatus("Snapshot #" + e.snapshotId() + ": " + model.rows.size()
                            + " verified web target(s). Apply scope before sending anything.");
                });
            } catch (Exception ex) {
                fail("Could not load targets", ex);
            }
        });
    }

    /** Adds every target to Burp's scope and pins hostnames to mangwon's IPs. */
    private void applyScope() {
        ApiModel.BurpExport e = export;
        if (e == null) {
            return;
        }
        worker.submit(() -> {
            try {
                for (ApiModel.Target t : e.targets()) {
                    api.scope().includeInScope(t.url());
                }
                List<ApiModel.HostnameOverride> pins = e.pins();
                String before = api.burpSuite().exportProjectOptionsAsJson(HostnamePins.PATH);
                api.burpSuite().importProjectOptionsFromJson(HostnamePins.mergedImportJson(before, pins));
                List<String> missing = HostnamePins.missing(
                        api.burpSuite().exportProjectOptionsAsJson(HostnamePins.PATH), pins);
                pinsVerified = missing.isEmpty();
                SwingUtilities.invokeLater(() -> {
                    auditButton.setEnabled(true);
                    if (missing.isEmpty()) {
                        setStatus("Added " + e.targets().size() + " target(s) to scope and pinned "
                                + pins.size() + " hostname(s) to the IPs mangwon checked.");
                    } else {
                        setStatus("Scope applied, but Burp did not keep " + missing.size()
                                + " hostname pin(s), e.g. " + missing.get(0)
                                + ". Add them under Settings > Network > DNS before testing.");
                    }
                });
                api.logging().logToOutput("mangwon: applied scope for snapshot #" + e.snapshotId()
                        + ", unpinned hostnames: " + missing);
            } catch (Exception ex) {
                fail("Applying scope failed", ex);
            }
        });
    }

    /** Prepares Repeater tabs. No request is sent until the user clicks Send there. */
    private void sendToRepeater() {
        List<ApiModel.Target> picked = selectedInScope();
        for (ApiModel.Target t : picked) {
            api.repeater().sendToRepeater(HttpRequest.httpRequestFromUrl(t.url()), "mangwon " + t.host());
        }
        if (!picked.isEmpty()) {
            setStatus("Sent " + picked.size() + " request(s) to Repeater.");
        }
    }

    /** Burp Professional only: an active audit sends attack payloads, so it is confirmed first. */
    private void startAudit() {
        List<ApiModel.Target> picked = selectedInScope();
        if (picked.isEmpty()) {
            return;
        }
        String warning = "Start an ACTIVE audit of " + picked.size() + " target(s)?\n\n"
                + "Burp will send attack payloads to them. Only continue if they are covered by your written authorization."
                + (pinsVerified ? "" : "\n\nWarning: hostname pins could not be verified, so Burp may resolve these names to other addresses.");
        if (JOptionPane.showConfirmDialog(this, warning, "mangwon: active audit",
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE) != JOptionPane.OK_OPTION) {
            return;
        }
        Audit audit = api.scanner().startAudit(AuditConfiguration.auditConfiguration(BuiltInAuditConfiguration.LEGACY_ACTIVE_AUDIT_CHECKS));
        for (ApiModel.Target t : picked) {
            audit.addRequest(HttpRequest.httpRequestFromUrl(t.url()));
        }
        setStatus("Started an active audit of " + picked.size() + " target(s); see Burp's Dashboard.");
    }

    // ---- helpers --------------------------------------------------------------

    /** Selected targets, refusing any that Burp does not consider in scope. */
    private List<ApiModel.Target> selectedInScope() {
        List<ApiModel.Target> picked = new ArrayList<>();
        List<String> outside = new ArrayList<>();
        for (int viewRow : table.getSelectedRows()) {
            ApiModel.Target t = model.rows.get(table.convertRowIndexToModel(viewRow));
            if (api.scope().isInScope(t.url())) {
                picked.add(t);
            } else {
                outside.add(t.url());
            }
        }
        if (picked.isEmpty() && outside.isEmpty()) {
            setStatus("Select one or more targets first.");
        } else if (!outside.isEmpty()) {
            setStatus(outside.size() + " selected target(s) are not in Burp's scope and were skipped. Click \"Apply scope & pin hosts\" first.");
        }
        return picked;
    }

    private MangwonClient client() {
        return new MangwonClient(urlField.getText(), new String(tokenField.getPassword()));
    }

    private void setTargetButtons(boolean on) {
        applyButton.setEnabled(on);
        repeaterButton.setEnabled(on);
    }

    private void fail(String what, Exception ex) {
        if (ex instanceof InterruptedException) {
            Thread.currentThread().interrupt();
        }
        api.logging().logToError("mangwon: " + what, ex);
        SwingUtilities.invokeLater(() -> setStatus(what + ": " + ex.getMessage()));
    }

    private void setStatus(String s) {
        status.setText(s);
    }

    private static String orDefault(String v, String d) {
        return v == null || v.isBlank() ? d : v;
    }

    /** Table model over the exported targets. */
    static final class TargetModel extends AbstractTableModel {
        private static final long serialVersionUID = 1L;
        private static final String[] COLUMNS = {"Change", "URL", "Status", "Title", "Server", "Tech", "IP"};
        final transient List<ApiModel.Target> rows = new ArrayList<>();

        void set(List<ApiModel.Target> targets) {
            rows.clear();
            rows.addAll(targets);
            fireTableDataChanged();
        }

        @Override public int getRowCount() { return rows.size(); }
        @Override public int getColumnCount() { return COLUMNS.length; }
        @Override public String getColumnName(int c) { return COLUMNS[c]; }
        @Override public Class<?> getColumnClass(int c) { return c == 2 ? Integer.class : String.class; }

        @Override
        public Object getValueAt(int r, int c) {
            ApiModel.Target t = rows.get(r);
            return switch (c) {
                case 0 -> t.change() == null ? "" : t.change();
                case 1 -> t.url();
                case 2 -> t.status();
                case 3 -> t.title();
                case 4 -> t.server();
                case 5 -> t.tech() == null ? "" : String.join(", ", t.tech());
                default -> t.ip();
            };
        }
    }
}
