package io.github.d0hy30n.mangwon.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.BurpSuiteEdition;
import org.junit.jupiter.api.Test;

import java.awt.Component;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Smoke test without Burp: a stand-in MontoyaApi built from dynamic proxies
 * answers every call, so initialize() runs end to end and its calls into
 * Burp can be inspected.
 */
class MangwonExtensionTest {
    private final List<String> calls = new ArrayList<>();
    private Component registeredTab;

    @SuppressWarnings("unchecked")
    private <T> T fake(Class<T> type, BurpSuiteEdition edition) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type}, (proxy, method, args) -> {
            calls.add(type.getSimpleName() + "." + method.getName());
            if (method.getName().equals("registerSuiteTab")) {
                registeredTab = (Component) args[1];
            }
            Class<?> r = method.getReturnType();
            if (r == BurpSuiteEdition.class) return edition;
            if (r == boolean.class) return false;
            if (r == int.class || r == long.class) return 0;
            if (r.isInterface()) return fake(r, edition);
            return null; // void, String (no saved preference) and the rest
        });
    }

    @Test
    void initializesAndRegistersTab() {
        new MangwonExtension().initialize(fake(MontoyaApi.class, BurpSuiteEdition.COMMUNITY_EDITION));
        assertTrue(calls.contains("Extension.setName"));
        assertTrue(calls.contains("Extension.registerUnloadingHandler"));
        assertInstanceOf(MangwonPanel.class, registeredTab);
        // Nothing is sent to Burp's scope, Repeater or scanner on load.
        assertFalse(calls.stream().anyMatch(c -> c.startsWith("Scope.") || c.startsWith("Repeater.") || c.startsWith("Scanner.")), calls.toString());
    }

    @Test
    void auditButtonOnlyInProfessional() {
        for (BurpSuiteEdition edition : BurpSuiteEdition.values()) {
            registeredTab = null;
            new MangwonExtension().initialize(fake(MontoyaApi.class, edition));
            boolean shown = findButton((java.awt.Container) registeredTab, "Start active audit (Pro)").isVisible();
            assertEquals(edition == BurpSuiteEdition.PROFESSIONAL, shown, edition.toString());
        }
    }

    private static javax.swing.JButton findButton(java.awt.Container c, String text) {
        for (Component child : c.getComponents()) {
            if (child instanceof javax.swing.JButton b && text.equals(b.getText())) {
                return b;
            }
            if (child instanceof java.awt.Container sub) {
                javax.swing.JButton found = findButton(sub, text);
                if (found != null) {
                    return found;
                }
            }
        }
        return null;
    }
}
