package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.context.annotation.Property;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.util.StringUtils;
import io.micronaut.http.MediaType;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.annotation.PathVariable;
import io.micronaut.json.JsonMapper;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.oauth2.client.metadata.InvalidClientMetadataException.Reason;
import io.micronaut.security.rules.SecurityRule;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import io.micronaut.test.support.TestPropertyProvider;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.FieldSource;
import reactor.core.publisher.Mono;
import tools.jackson.core.json.JsonReadFeature;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * An application whose JSON mapper accepts every extension of JSON it knows still reads only client metadata documents
 * which are JSON (RFC 8259).
 */
@Property(name = "spec.name", value = "ClientMetadataLenientMapperTest")
@Property(name = "micronaut.security.oauth2.client-metadata.allow-http", value = StringUtils.TRUE)
@Property(name = "micronaut.security.oauth2.client-metadata.allow-custom-ports", value = StringUtils.TRUE)
@Property(name = "micronaut.security.oauth2.client-metadata.allow-loopback", value = StringUtils.TRUE)
@Property(name = "micronaut.server.host", value = "localhost")
@Property(name = "test.loopback-server", value = "127.0.0.1,::1")
@MicronautTest
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class ClientMetadataLenientMapperTest implements TestPropertyProvider {

    /**
     * What follows the client_id, up to the end of the document.
     */
    static final List<String> EXTENSIONS = List.of(
        ",}",
        ",\"contacts\":[\"a\",]}",
        ",\"contacts\":[\"a\",,\"b\"]}",
        "/* comment */}",
        "// comment\n}",
        "# comment\n}",
        ",'client_name':'x'}",
        ",client_name:\"x\"}",
        ",\"client_name\":\"a\tb\"}",
        ",\"client_name\":\"\\x\"}",
        ",\"x\":01}",
        ",\"x\":+1}",
        ",\"x\":.5}",
        ",\"x\":5.}",
        ",\"x\":NaN}",
        ",\"x\":-Infinity}",
        ",\"x\":[,]}",
        ",\"x\":{\"y\":[{\"z\":1,}]}}",
        ",\"x\":" + "[".repeat(StrictJsonObject.MAX_DEPTH) + "]".repeat(StrictJsonObject.MAX_DEPTH) + "}");

    private static final String PATH = "/lenient/";

    @Override
    public Map<String, String> getProperties() {
        Map<String, String> properties = new HashMap<>();
        for (JsonReadFeature feature : JsonReadFeature.values()) {
            properties.put("micronaut.serde.jackson.json-read-features." + feature.name(), StringUtils.TRUE);
        }
        return properties;
    }

    private static String clientId(EmbeddedServer server, String end) {
        return clientId(server, end.getBytes(StandardCharsets.UTF_8));
    }

    private static String clientId(EmbeddedServer server, byte[] end) {
        return server.getURL() + PATH + "x" + HexFormat.of().formatHex(end);
    }

    /**
     * Otherwise the tests below would prove nothing.
     */
    @ParameterizedTest
    @FieldSource("EXTENSIONS")
    void theMapperAcceptsExtensions(String end, JsonMapper jsonMapper) throws IOException {
        assertNotNull(jsonMapper.readValue("{\"client_id\":\"x\"" + end, ClientMetadata.class));
    }

    @ParameterizedTest
    @FieldSource("EXTENSIONS")
    void rejectsExtensions(String end, EmbeddedServer server, ReactiveClientMetadataHttpClient client, ClientMetadataHttpClient blockingClient) {
        assertUnreadable(clientId(server, end), client, blockingClient);
    }

    @Test
    void rejectsWhatIsNotUtf8(EmbeddedServer server, ReactiveClientMetadataHttpClient client, ClientMetadataHttpClient blockingClient) {
        assertUnreadable(clientId(server, ",\"client_name\":\"\u00e9\"}".getBytes(StandardCharsets.ISO_8859_1)), client, blockingClient);
    }

    private static void assertUnreadable(String clientId, ReactiveClientMetadataHttpClient client, ClientMetadataHttpClient blockingClient) {
        assertEquals(Reason.UNREADABLE_DOCUMENT, assertThrows(InvalidClientMetadataException.class, () -> Mono.from(client.clientMetadata(clientId)).block()).getReason());
        assertEquals(Reason.UNREADABLE_DOCUMENT, assertThrows(InvalidClientMetadataException.class, () -> blockingClient.clientMetadata(clientId)).getReason());
    }

    @Test
    void acceptsJson(EmbeddedServer server, ReactiveClientMetadataHttpClient client, ClientMetadataHttpClient blockingClient) {
        String clientId = clientId(server, " , \"client_name\" : \"// \\\" \\u00e9 /* ,} \" , \"x\" : [ -0.5e+3 , true , false , null , { } , [ ] ] ,"
            + " \"tos_uri\" : \"https://example.org/\u00fc\" }\n");
        for (ClientMetadata metadata : List.of(Mono.from(client.clientMetadata(clientId)).block(), blockingClient.clientMetadata(clientId))) {
            assertEquals(clientId, metadata.clientId());
            assertEquals("// \" \u00e9 /* ,} ", metadata.clientName());
            assertEquals("https://example.org/\u00fc", metadata.tosUri());
        }
    }

    @Test
    void acceptsNestedValues(EmbeddedServer server, ReactiveClientMetadataHttpClient client, ClientMetadataHttpClient blockingClient) {
        String clientId = clientId(server, ",\"x\":" + "[".repeat(StrictJsonObject.MAX_DEPTH - 1) + "]".repeat(StrictJsonObject.MAX_DEPTH - 1) + "}");
        assertEquals(clientId, Mono.from(client.clientMetadata(clientId)).block().clientId());
        assertEquals(clientId, blockingClient.clientMetadata(clientId).clientId());
    }

    @Requires(property = "spec.name", value = "ClientMetadataLenientMapperTest")
    @Controller
    static class DocumentController {

        private final EmbeddedServer embeddedServer;

        DocumentController(EmbeddedServer embeddedServer) {
            this.embeddedServer = embeddedServer;
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get(value = PATH + "{hex}", produces = MediaType.APPLICATION_JSON)
        byte[] document(@PathVariable String hex) {
            ByteArrayOutputStream document = new ByteArrayOutputStream();
            document.writeBytes(("{\"client_id\":\"" + embeddedServer.getURL() + PATH + hex + "\"").getBytes(StandardCharsets.UTF_8));
            document.writeBytes(HexFormat.of().parseHex(hex.substring(1)));
            return document.toByteArray();
        }
    }
}
