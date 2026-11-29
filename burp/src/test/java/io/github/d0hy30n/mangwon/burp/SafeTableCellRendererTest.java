package io.github.d0hy30n.mangwon.burp;

import org.junit.jupiter.api.Test;

import javax.swing.JLabel;
import javax.swing.JTable;
import javax.swing.plaf.basic.BasicHTML;
import javax.swing.table.DefaultTableCellRenderer;

import static org.junit.jupiter.api.Assertions.*;

class SafeTableCellRendererTest {
    private static final String HOSTILE = "<html><img src='http://attacker.test/track'><b>Login</b></html>";

    @Test
    void hostileTitleIsShownAsText() {
        JLabel label = (JLabel) new SafeTableCellRenderer()
                .getTableCellRendererComponent(new JTable(), HOSTILE, false, false, 0, 0);
        assertEquals(HOSTILE, label.getText());
        // BasicHTML stores a rendering View under this key only when it
        // parses the text as HTML (which would also fetch the image).
        assertNull(label.getClientProperty(BasicHTML.propertyKey), "text was rendered as HTML");
    }

    @Test
    void plainSwingWouldRenderIt() {
        // Control case: proves the test above can fail.
        JLabel label = (JLabel) new DefaultTableCellRenderer()
                .getTableCellRendererComponent(new JTable(), HOSTILE, false, false, 0, 0);
        assertNotNull(label.getClientProperty(BasicHTML.propertyKey), "plain Swing should parse HTML");
    }
}
