package com.adminsec.csrfpoc;

import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PreviewServerTest {
    @Test
    void servesOnlyTheCurrentRandomLoopbackUrlWithoutCaching() throws Exception {
        HttpClient client = HttpClient.newHttpClient();
        try (PreviewServer server = new PreviewServer()) {
            URI first = server.publish("<h1>first</h1>");
            HttpResponse<String> firstResponse = get(client, first);
            assertEquals("127.0.0.1", first.getHost());
            assertTrue(first.getPath().matches("/csrf-poc/[0-9a-f]{48}"));
            assertEquals(200, firstResponse.statusCode());
            assertEquals("<h1>first</h1>", firstResponse.body());
            assertTrue(firstResponse.headers().firstValue("Cache-Control").orElse("").contains("no-store"));

            URI second = server.publish("<h1>second</h1>");
            assertNotEquals(first.getPath(), second.getPath());
            assertEquals(404, get(client, first).statusCode());
            assertEquals("<h1>second</h1>", get(client, second).body());

            HttpRequest post = HttpRequest.newBuilder(second).POST(HttpRequest.BodyPublishers.noBody()).build();
            assertEquals(405, client.send(post, HttpResponse.BodyHandlers.ofString()).statusCode());
        }
    }

    private static HttpResponse<String> get(HttpClient client, URI uri) throws Exception {
        return client.send(HttpRequest.newBuilder(uri).GET().build(), HttpResponse.BodyHandlers.ofString());
    }
}
