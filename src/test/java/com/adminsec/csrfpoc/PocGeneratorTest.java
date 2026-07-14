package com.adminsec.csrfpoc;

import burp.api.montoya.http.message.ContentType;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class PocGeneratorTest {
    private final PocGenerator generator = new PocGenerator();

    @Test
    void autoGeneratesGetFormWithDuplicateAndBlankParameters() {
        HttpRequest request = request("GET", "https://example.test/change?role=user&role=admin&empty=#fragment",
                ContentType.NONE, "", List.of(param("role", "user"), param("role", "admin"), param("empty", "")),
                List.of(), List.of(), null);

        PocResult result = generator.generate(request, PocOptions.defaults());

        assertEquals(CsrfTechnique.HTML_FORM, result.technique());
        assertTrue(result.html().contains("action=\"https://example.test/change\" method=\"GET\""));
        assertEquals(2, occurrences(result.html(), "name=\"role\""));
        assertTrue(result.html().contains("name=\"empty\" value=\"\""));
        assertTrue(result.html().contains("document.getElementById('csrf-form').submit()"));
    }

    @Test
    void urlEncodedPostPreservesQueryAndEscapesFields() {
        HttpRequest request = request("POST", "https://example.test/profile?flow=1", ContentType.URL_ENCODED,
                "name=%3Cadmin%3E&bio=a%26b", List.of(),
                List.of(param("name", "<admin>"), param("bio", "a&b")),
                List.of(header("Content-Type", "application/x-www-form-urlencoded")),
                "application/x-www-form-urlencoded");

        PocResult result = generator.generate(request, PocOptions.defaults());

        assertEquals(CsrfTechnique.HTML_FORM, result.technique());
        assertTrue(result.html().contains("action=\"https://example.test/profile?flow=1\""));
        assertTrue(result.html().contains("value=\"&lt;admin&gt;\""));
        assertTrue(result.html().contains("value=\"a&amp;b\""));
    }

    @Test
    void csrfLikeParametersAreRemovedOnlyWhenRequested() {
        HttpRequest request = request("POST", "https://example.test/profile", ContentType.URL_ENCODED,
                "email=a%40b.test&csrf_token=secret", List.of(),
                List.of(param("email", "a@b.test"), param("csrf_token", "secret")), List.of(), null);

        PocResult retained = generator.generate(request, PocOptions.defaults());
        PocResult stripped = generator.generate(request,
                new PocOptions(CsrfTechnique.AUTO, false, true));

        assertTrue(retained.html().contains("secret"));
        assertFalse(stripped.html().contains("secret"));
        assertTrue(stripped.warnings().stream().anyMatch(value -> value.contains("Removed 1")));
        assertFalse(stripped.html().contains("document.getElementById('csrf-form').submit()"));
    }

    @Test
    void jsonUsesXhrWithoutCredentialLeakAndWarnsAboutPreflight() {
        String body = "{\"value\":\"</script>\",\"line\":\"\u2028\"}";
        HttpRequest request = request("POST", "https://api.example.test/profile", ContentType.JSON, body,
                List.of(), List.of(), List.of(
                        header("Content-Type", "application/json"),
                        header("Cookie", "session=top-secret-cookie"),
                        header("Authorization", "Bearer top-secret-token"),
                        header("X-Requested-With", "XMLHttpRequest")), "application/json");

        PocResult result = generator.generate(request, PocOptions.defaults());

        assertEquals(CsrfTechnique.XHR, result.technique());
        assertTrue(result.html().contains("new XMLHttpRequest()"));
        assertTrue(result.html().contains("\\u003c/script\\u003e"));
        assertTrue(result.html().contains("\\u2028"));
        assertFalse(result.html().contains("top-secret-cookie"));
        assertFalse(result.html().contains("top-secret-token"));
        assertTrue(result.warnings().stream().anyMatch(value -> value.contains("preflight")));
        assertTrue(result.warnings().stream().anyMatch(value -> value.contains("Authorization was omitted")));
    }

    @Test
    void bodyContainingEqualsUsesPlainTextForm() {
        String body = "<account role=\"admin\">alice</account>";
        HttpRequest request = request("POST", "https://example.test/xml", ContentType.XML, body,
                List.of(), List.of(), List.of(header("Content-Type", "application/xml")), "application/xml");

        PocResult result = generator.generate(request, PocOptions.defaults());

        assertEquals(CsrfTechnique.PLAIN_TEXT_FORM, result.technique());
        assertTrue(result.html().contains("enctype=\"text/plain\""));
        assertTrue(result.html().contains("name=\"&lt;account role\""));
        assertTrue(result.warnings().stream().anyMatch(value -> value.contains("Content-Type to text/plain")));
    }

    @Test
    void multipartCreatesFieldsAndManualFileInputWithoutAutoSubmit() {
        String body = "--AaB03x\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n"
                + "--AaB03x\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"a.txt\"\r\n"
                + "Content-Type: text/plain\r\n\r\ndata\r\n--AaB03x--\r\n";
        String contentType = "multipart/form-data; boundary=AaB03x";
        HttpRequest request = request("POST", "https://example.test/upload", ContentType.MULTIPART, body,
                List.of(), List.of(), List.of(header("Content-Type", contentType)), contentType);

        PocResult result = generator.generate(request, PocOptions.defaults());

        assertEquals(CsrfTechnique.HTML_FORM, result.technique());
        assertTrue(result.html().contains("name=\"title\" value=\"hello\""));
        assertTrue(result.html().contains("type=\"file\" name=\"upload\""));
        assertFalse(result.html().contains("document.getElementById('csrf-form').submit()"));
        assertTrue(result.warnings().stream().anyMatch(value -> value.contains("cannot prefill file")));
    }

    @Test
    void unsafeMethodUsesXhrAndReportsMethodPreflight() {
        HttpRequest request = request("DELETE", "https://example.test/account", ContentType.URL_ENCODED,
                "confirm=yes", List.of(), List.of(param("confirm", "yes")),
                List.of(header("Content-Type", "application/x-www-form-urlencoded")),
                "application/x-www-form-urlencoded");

        PocResult result = generator.generate(request, PocOptions.defaults());

        assertEquals(CsrfTechnique.XHR, result.technique());
        assertTrue(result.html().contains("xhr.open(\"DELETE\""));
        assertTrue(result.warnings().stream().anyMatch(value -> value.contains("method DELETE")));
    }

    @Test
    void forcedIncompatibleFormIsClearlyBestEffort() {
        HttpRequest request = request("PATCH", "https://example.test/profile", ContentType.JSON,
                "{\"name\":\"new\"}", List.of(), List.of(), List.of(), null);

        PocResult result = generator.generate(request,
                new PocOptions(CsrfTechnique.HTML_FORM, true, false));

        assertEquals(CsrfTechnique.HTML_FORM, result.technique());
        assertTrue(result.html().contains("method=\"POST\""));
        assertTrue(result.warnings().stream().anyMatch(value -> value.contains("changes PATCH to POST")));
        assertTrue(result.warnings().stream().anyMatch(value -> value.contains("cannot be reproduced exactly")));
    }

    @Test
    void rejectsNonHttpAndCredentialBearingUrls() {
        HttpRequest file = request("GET", "file:///tmp/test", ContentType.NONE, "", List.of(), List.of(), List.of(), null);
        HttpRequest credentials = request("GET", "https://user:pass@example.test/", ContentType.NONE, "",
                List.of(), List.of(), List.of(), null);

        assertThrows(IllegalArgumentException.class, () -> generator.generate(file, PocOptions.defaults()));
        assertThrows(IllegalArgumentException.class, () -> generator.generate(credentials, PocOptions.defaults()));
    }

    @Test
    void javascriptEncodingCannotCloseTheScriptBlock() {
        String encoded = PocGenerator.js("</script>\n\"&\u2029");
        assertFalse(encoded.contains("</script>"));
        assertTrue(encoded.contains("\\u003c/script\\u003e"));
        assertTrue(encoded.contains("\\n\\\"\\u0026\\u2029"));
    }

    private static HttpRequest request(String method, String url, ContentType type, String body,
                                       List<ParsedHttpParameter> urlParameters,
                                       List<ParsedHttpParameter> bodyParameters,
                                       List<HttpHeader> headers, String contentTypeHeader) {
        HttpRequest request = mock(HttpRequest.class);
        when(request.method()).thenReturn(method);
        when(request.url()).thenReturn(url);
        when(request.contentType()).thenReturn(type);
        when(request.bodyToString()).thenReturn(body);
        when(request.parameters(HttpParameterType.URL)).thenReturn(urlParameters);
        when(request.parameters(HttpParameterType.BODY)).thenReturn(bodyParameters);
        when(request.headers()).thenReturn(new ArrayList<>(headers));
        when(request.hasHeader("Content-Type")).thenReturn(contentTypeHeader != null);
        when(request.headerValue("Content-Type")).thenReturn(contentTypeHeader);
        return request;
    }

    private static ParsedHttpParameter param(String name, String value) {
        ParsedHttpParameter parameter = mock(ParsedHttpParameter.class);
        when(parameter.name()).thenReturn(name);
        when(parameter.value()).thenReturn(value);
        return parameter;
    }

    private static HttpHeader header(String name, String value) {
        HttpHeader header = mock(HttpHeader.class);
        when(header.name()).thenReturn(name);
        when(header.value()).thenReturn(value);
        return header;
    }

    private static int occurrences(String source, String value) {
        int count = 0;
        for (int index = 0; (index = source.indexOf(value, index)) >= 0; index += value.length()) count++;
        return count;
    }
}
