package io.github.d0hy30n.mangwon.burp;

import java.util.List;

/**
 * JSON shapes of the mangwon API, as records. Gson maps snake_case JSON
 * fields to these camelCase names (FieldNamingPolicy.LOWER_CASE_WITH_UNDERSCORES).
 */
final class ApiModel {
    private ApiModel() {}

    record Snapshot(long id, String scopeName, String status, boolean degraded) {}

    record SnapshotCounts(Snapshot snapshot, int total, int inScope, int alive, int outOfScope, int webServices) {}

    /** One entry of GET /api/v1/scopes. latest is null before the first completed scan. */
    record ScopeSummary(String name, SnapshotCounts latest) {}

    record Target(String url, String host, String scheme, int port, String ip, int status,
                  String title, String server, List<String> tech, String change) {}

    record HostnameOverride(boolean enabled, String hostname, String ipAddress) {}

    record Connections(List<HostnameOverride> hostnameResolution) {}

    record ProjectSection(Connections connections) {}

    record ProjectOptions(ProjectSection projectOptions) {}

    /** GET /api/v1/scopes/{name}/burp */
    record BurpExport(String scope, long snapshotId, List<Target> targets, ProjectOptions projectOptions) {
        List<HostnameOverride> pins() {
            if (projectOptions == null || projectOptions.projectOptions() == null
                    || projectOptions.projectOptions().connections() == null
                    || projectOptions.projectOptions().connections().hostnameResolution() == null) {
                return List.of();
            }
            return projectOptions.projectOptions().connections().hostnameResolution();
        }
    }
}
