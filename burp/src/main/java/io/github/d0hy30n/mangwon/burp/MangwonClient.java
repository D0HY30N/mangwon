package io.github.d0hy30n.mangwon.burp;

import com.google.gson.FieldNamingPolicy;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.reflect.TypeToken;

import java.io.IOException;
import java.lang.reflect.Type;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;

/** Read-only client for the mangwon JSON API. */
final class MangwonClient {
    static final Gson GSON = new GsonBuilder()
            .setFieldNamingPolicy(FieldNamingPolicy.LOWER_CASE_WITH_UNDERSCORES)
            .create();

    private final URI base;
    private final String token;
    private final HttpClient http;

    MangwonClient(String baseUrl, String token) {
        this.base = LocalUrl.parse(baseUrl);
        if (token == null || token.isBlank()) {
            throw new IllegalArgumentException("Paste the token from the file `mangwon serve` mentions");
        }
        this.token = token.trim();
        this.http = HttpClient.newBuilder()
                // Talk to mangwon directly, never through Burp's or the
                // system's proxy, so the token is not handed to anyone else.
                .proxy(HttpClient.Builder.NO_PROXY)
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(Duration.ofSeconds(5))
                .build();
    }

    List<ApiModel.ScopeSummary> scopes() throws IOException, InterruptedException {
        return get("/api/v1/scopes", new TypeToken<List<ApiModel.ScopeSummary>>() {}.getType());
    }

    ApiModel.BurpExport burpExport(String scope) throws IOException, InterruptedException {
        return get("/api/v1/scopes/" + pathSegment(scope) + "/burp", ApiModel.BurpExport.class);
    }

    private <T> T get(String path, Type type) throws IOException, InterruptedException {
        HttpRequest req = HttpRequest.newBuilder(base.resolve(path))
                .header("Authorization", "Bearer " + token)
                .header("Accept", "application/json")
                .timeout(Duration.ofSeconds(15))
                .GET()
                .build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        if (resp.statusCode() != 200) {
            throw new IOException("mangwon answered " + resp.statusCode() + errorDetail(resp.body()));
        }
        try {
            T value = GSON.fromJson(resp.body(), type);
            if (value == null) {
                throw new IOException("mangwon returned an empty response");
            }
            return value;
        } catch (JsonParseException e) {
            throw new IOException("mangwon returned unexpected JSON: " + e.getMessage(), e);
        }
    }

    private static String errorDetail(String body) {
        try {
            JsonObject o = GSON.fromJson(body, JsonObject.class);
            if (o != null && o.has("error")) {
                return ": " + o.get("error").getAsString();
            }
        } catch (RuntimeException ignored) {
            // not JSON: the status code alone has to do
        }
        return "";
    }

    /** Encodes a scope name as one URL path segment. */
    static String pathSegment(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8).replace("+", "%20");
    }
}
