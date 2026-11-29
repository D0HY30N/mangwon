package io.github.d0hy30n.mangwon.burp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

/**
 * Entry point Burp calls when the jar is loaded (Montoya API).
 *
 * Works in Burp Community and Professional; the active-audit button only
 * appears in Professional, which is the only edition with a scanner.
 */
public final class MangwonExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("mangwon");
        MangwonPanel panel = new MangwonPanel(api);
        api.userInterface().registerSuiteTab("mangwon", panel);
        api.extension().registerUnloadingHandler(panel::shutdown);
        api.logging().logToOutput("mangwon loaded. Start `mangwon serve`, then connect from the mangwon tab.");
    }
}
