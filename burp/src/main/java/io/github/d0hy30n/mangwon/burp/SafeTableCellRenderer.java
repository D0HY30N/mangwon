package io.github.d0hy30n.mangwon.burp;

import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JTable;
import javax.swing.table.DefaultTableCellRenderer;
import java.awt.Component;

/**
 * A table cell renderer that never interprets text as HTML.
 *
 * Swing labels render any text starting with "&lt;html&gt;" as HTML. Page
 * titles and Server headers are chosen by the scanned host, so a title like
 * "&lt;html&gt;&lt;img src=http://attacker/...&gt;" would make Burp fetch a
 * remote image (revealing the tester) or let a target restyle the table.
 * Setting the "html.disable" client property turns that off.
 */
final class SafeTableCellRenderer extends DefaultTableCellRenderer {
    private static final long serialVersionUID = 1L;

    SafeTableCellRenderer() {
        disableHtml(this);
    }

    @Override
    public Component getTableCellRendererComponent(JTable table, Object value, boolean isSelected,
                                                   boolean hasFocus, int row, int column) {
        disableHtml(this); // set before setText(), which is when Swing decides
        Component c = super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
        if (c instanceof JLabel label) {
            label.setToolTipText(null); // tooltips are HTML-capable too
        }
        return c;
    }

    /** Disables HTML rendering on any label-like component (also used for the status line). */
    static <T extends JComponent> T disableHtml(T c) {
        c.putClientProperty("html.disable", Boolean.TRUE);
        return c;
    }
}
