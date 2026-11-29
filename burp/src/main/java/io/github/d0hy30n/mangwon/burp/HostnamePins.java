package io.github.d0hy30n.mangwon.burp;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Merges mangwon's hostname-to-IP pins into Burp's DNS overrides and checks
 * that Burp accepted them.
 *
 * Burp exposes these overrides only as project-options JSON
 * (exportProjectOptionsAsJson / importProjectOptionsFromJson), and
 * PortSwigger publishes no schema for it. Two consequences shape this class:
 * <ul>
 *   <li>Importing a list replaces the whole list, so the user's own overrides
 *       are read first and kept (ours win only for our hostnames).</li>
 *   <li>The import is verified by exporting again. If a Burp version uses a
 *       different layout, the user is told instead of trusting silently.</li>
 * </ul>
 */
final class HostnamePins {
    static final String PATH = "project_options.connections.hostname_resolution";

    private HostnamePins() {}

    /** Reads the override list out of an exported options document. */
    static List<ApiModel.HostnameOverride> parse(String exportedJson) {
        List<ApiModel.HostnameOverride> out = new ArrayList<>();
        JsonArray list = listIn(exportedJson);
        if (list == null) {
            return out;
        }
        for (JsonElement e : list) {
            if (!e.isJsonObject()) {
                continue;
            }
            JsonObject o = e.getAsJsonObject();
            String host = string(o, "hostname");
            String ip = string(o, "ip_address");
            if (host != null && ip != null) {
                boolean enabled = !o.has("enabled") || o.get("enabled").getAsBoolean();
                out.add(new ApiModel.HostnameOverride(enabled, host, ip));
            }
        }
        return out;
    }

    /** The document to import: existing overrides, with ours added or replacing same-name ones. */
    static String mergedImportJson(String exportedJson, List<ApiModel.HostnameOverride> ours) {
        Map<String, ApiModel.HostnameOverride> merged = new LinkedHashMap<>();
        for (ApiModel.HostnameOverride o : parse(exportedJson)) {
            merged.put(o.hostname().toLowerCase(), o);
        }
        for (ApiModel.HostnameOverride o : ours) {
            merged.put(o.hostname().toLowerCase(), new ApiModel.HostnameOverride(true, o.hostname(), o.ipAddress()));
        }
        JsonArray list = new JsonArray();
        for (ApiModel.HostnameOverride o : merged.values()) {
            JsonObject e = new JsonObject();
            e.addProperty("enabled", o.enabled());
            e.addProperty("hostname", o.hostname());
            e.addProperty("ip_address", o.ipAddress());
            list.add(e);
        }
        JsonObject connections = new JsonObject();
        connections.add("hostname_resolution", list);
        JsonObject project = new JsonObject();
        project.add("connections", connections);
        JsonObject root = new JsonObject();
        root.add("project_options", project);
        return root.toString();
    }

    /** Hostnames of ours that Burp does not have enabled with the same IP. */
    static List<String> missing(String exportedJson, List<ApiModel.HostnameOverride> ours) {
        Map<String, ApiModel.HostnameOverride> present = new LinkedHashMap<>();
        for (ApiModel.HostnameOverride o : parse(exportedJson)) {
            present.put(o.hostname().toLowerCase(), o);
        }
        List<String> out = new ArrayList<>();
        for (ApiModel.HostnameOverride o : ours) {
            ApiModel.HostnameOverride p = present.get(o.hostname().toLowerCase());
            if (p == null || !p.enabled() || !p.ipAddress().equals(o.ipAddress())) {
                out.add(o.hostname());
            }
        }
        return out;
    }

    private static JsonArray listIn(String json) {
        JsonElement cur;
        try {
            cur = MangwonClient.GSON.fromJson(json, JsonElement.class);
        } catch (RuntimeException e) {
            return null;
        }
        for (String key : PATH.split("\\.")) {
            if (cur == null || !cur.isJsonObject() || !cur.getAsJsonObject().has(key)) {
                return null;
            }
            cur = cur.getAsJsonObject().get(key);
        }
        return cur != null && cur.isJsonArray() ? cur.getAsJsonArray() : null;
    }

    private static String string(JsonObject o, String key) {
        JsonElement e = o.get(key);
        return e != null && e.isJsonPrimitive() ? e.getAsString() : null;
    }
}
