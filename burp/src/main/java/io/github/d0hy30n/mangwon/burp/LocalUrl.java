package io.github.d0hy30n.mangwon.burp;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Set;

/**
 * Validates the mangwon server address entered in the extension.
 *
 * The token sent with every request grants read access to an attack-surface
 * map, so it may only ever go to a loopback address: `mangwon serve`
 * refuses to listen anywhere else, and the extension refuses to talk
 * anywhere else. That also rules out the token leaking to a typo'd or
 * look-alike host.
 */
final class LocalUrl {
    private static final Set<String> LOOPBACK = Set.of("127.0.0.1", "localhost", "[::1]");

    private LocalUrl() {}

    /** Returns "http://host:port" or throws with a message fit for the UI. */
    static URI parse(String input) {
        URI u;
        try {
            u = new URI(input.trim());
        } catch (URISyntaxException e) {
            throw new IllegalArgumentException("Not a valid URL: " + input);
        }
        if (!"http".equalsIgnoreCase(u.getScheme())) {
            throw new IllegalArgumentException("Use http:// (mangwon serve listens on plain HTTP on localhost)");
        }
        String host = u.getHost() == null ? null : u.getHost().toLowerCase();
        if (host == null || !LOOPBACK.contains(host)) {
            throw new IllegalArgumentException("Only 127.0.0.1, localhost or [::1] are allowed: the token must never leave this machine");
        }
        if (u.getPort() < 1 || u.getPort() > 65535) {
            throw new IllegalArgumentException("Include the port, e.g. http://127.0.0.1:7878");
        }
        if (u.getRawUserInfo() != null || u.getRawQuery() != null || u.getRawFragment() != null
                || (u.getRawPath() != null && !u.getRawPath().isEmpty() && !u.getRawPath().equals("/"))) {
            throw new IllegalArgumentException("Enter only scheme, host and port, e.g. http://127.0.0.1:7878");
        }
        return URI.create("http://" + host + ":" + u.getPort());
    }
}
