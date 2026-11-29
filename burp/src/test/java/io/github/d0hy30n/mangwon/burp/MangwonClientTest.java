package io.github.d0hy30n.mangwon.burp;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Runs the client against a local HTTP server that replays responses
 * captured from a real `mangwon serve`, so the Go/Java JSON contract is
 * checked on every build.
 */
class MangwonClientTest {
    private static final String TOKEN = "test-token-0123456789-abcdefghijklmnopqrstuvwxyz";
    private HttpServer server;
    private final AtomicReference<String> lastAuth = new AtomicReference<>();
    private final AtomicReference<String> lastPath = new AtomicReference<>();

    @BeforeEach
    void start() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            lastAuth.set(exchange.getRequestHeaders().getFirst("Authorization"));
            lastPath.set(exchange.getRequestURI().getRawPath());
            String path = exchange.getRequestURI().getPath();
            byte[] body;
            int status = 200;
            if (!("Bearer " + TOKEN).equals(lastAuth.get())) {
                status = 401;
                body = "{\"error\":\"missing or invalid token\"}".getBytes(StandardCharsets.UTF_8);
            } else if (path.equals("/api/v1/scopes")) {
                body = fixture("scopes.json");
            } else if (path.endsWith("/burp")) {
                body = fixture("burp-export.json");
            } else {
                status = 404;
                body = "{\"error\":\"not found\"}".getBytes(StandardCharsets.UTF_8);
            }
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(status, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
    }

    @AfterEach
    void stop() {
        server.stop(0);
    }

    private static byte[] fixture(String name) throws IOException {
        try (InputStream in = MangwonClientTest.class.getResourceAsStream("/" + name)) {
            assertNotNull(in, name);
            return in.readAllBytes();
        }
    }

    private String url() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @Test
    void parsesRealServerResponses() throws Exception {
        MangwonClient c = new MangwonClient(url(), TOKEN);

        List<ApiModel.ScopeSummary> scopes = c.scopes();
        assertEquals(1, scopes.size());
        assertEquals("demo", scopes.get(0).name());
        assertEquals(3, scopes.get(0).latest().snapshot().id());
        assertEquals("Bearer " + TOKEN, lastAuth.get());

        ApiModel.BurpExport e = c.burpExport("demo");
        assertEquals(3, e.snapshotId());
        assertEquals(2, e.targets().size());
        ApiModel.Target first = e.targets().get(0);
        assertEquals("http://example.com", first.url());
        assertEquals(80, first.port());
        assertEquals("Example Domain", first.title());
        assertEquals(List.of("Cloudflare", "HTTP/3"), first.tech());
        assertEquals(List.of(new ApiModel.HostnameOverride(true, "example.com", "104.20.23.154")), e.pins());
    }

    @Test
    void reportsServerErrors() {
        MangwonClient wrongToken = new MangwonClient(url(), "x".repeat(40));
        IOException e = assertThrows(IOException.class, wrongToken::scopes);
        assertTrue(e.getMessage().contains("401") && e.getMessage().contains("invalid token"), e.getMessage());
    }

    @Test
    void encodesScopeNamesAsOnePathSegment() throws Exception {
        new MangwonClient(url(), TOKEN).burpExport("a b/../x");
        assertEquals("/api/v1/scopes/a%20b%2F..%2Fx/burp", lastPath.get());
    }

    @Test
    void refusesBlankToken() {
        assertThrows(IllegalArgumentException.class, () -> new MangwonClient(url(), "  "));
    }
}
