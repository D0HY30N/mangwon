package io.github.d0hy30n.mangwon.burp;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HostnamePinsTest {
    private static final List<ApiModel.HostnameOverride> OURS = List.of(
            new ApiModel.HostnameOverride(true, "www.example.com", "192.0.2.10"),
            new ApiModel.HostnameOverride(true, "api.example.com", "192.0.2.11"));

    /** What Burp exports when the user already has overrides of their own. */
    private static final String EXISTING = """
            {"project_options":{"connections":{"hostname_resolution":[
              {"enabled":true,"hostname":"intranet.local","ip_address":"10.0.0.1"},
              {"enabled":false,"hostname":"WWW.example.com","ip_address":"203.0.113.9"}
            ]}}}""";

    @Test
    void mergeKeepsUserOverridesAndReplacesOurs() {
        String json = HostnamePins.mergedImportJson(EXISTING, OURS);
        List<ApiModel.HostnameOverride> merged = HostnamePins.parse(json);
        assertEquals(List.of(
                new ApiModel.HostnameOverride(true, "intranet.local", "10.0.0.1"),   // user's, untouched
                new ApiModel.HostnameOverride(true, "www.example.com", "192.0.2.10"), // replaced, case-insensitively
                new ApiModel.HostnameOverride(true, "api.example.com", "192.0.2.11")  // added
        ), merged);
    }

    @Test
    void mergeIntoEmptyOrUnknownLayout() {
        for (String exported : List.of("{}", "", "not json", "{\"project_options\":{}}")) {
            assertEquals(OURS, HostnamePins.parse(HostnamePins.mergedImportJson(exported, OURS)), exported);
        }
    }

    @Test
    void verificationFindsWhatBurpDidNotKeep() {
        assertTrue(HostnamePins.missing(HostnamePins.mergedImportJson("{}", OURS), OURS).isEmpty());
        // A Burp version with a different layout exports nothing we recognize.
        assertEquals(List.of("www.example.com", "api.example.com"), HostnamePins.missing("{}", OURS));
        // Present but disabled, or pointing elsewhere, does not count.
        assertEquals(List.of("www.example.com"), HostnamePins.missing(EXISTING, List.of(OURS.get(0))));
    }
}
