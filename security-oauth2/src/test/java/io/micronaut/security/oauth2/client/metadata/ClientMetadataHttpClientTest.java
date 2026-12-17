package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.context.annotation.Property;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.annotation.NonBlocking;
import io.micronaut.core.io.socket.SocketUtils;
import io.micronaut.core.util.StringUtils;
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MediaType;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.annotation.PathVariable;
import io.micronaut.http.client.HttpClient;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.oauth2.client.metadata.InvalidClientMetadataException.Reason;
import io.micronaut.security.rules.SecurityRule;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.FieldSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Functional test of {@link ClientMetadataHttpClient} and {@link ReactiveClientMetadataHttpClient}, which fetch client
 * metadata documents from the embedded server.
 */
@Property(name = "spec.name", value = "ClientMetadataHttpClientTest")
@Property(name = "micronaut.security.oauth2.client-metadata.allow-http", value = StringUtils.TRUE)
@Property(name = "micronaut.security.oauth2.client-metadata.allow-custom-ports", value = StringUtils.TRUE)
@Property(name = "micronaut.security.oauth2.client-metadata.allow-loopback", value = StringUtils.TRUE)
@Property(name = "micronaut.server.host", value = "localhost")
@Property(name = "micronaut.server.date-header", value = StringUtils.FALSE)
@Property(name = "test.loopback-server", value = "127.0.0.1,::1")
@MicronautTest
class ClientMetadataHttpClientTest {

    private static final String METADATA_PATH = "/oauth/client-metadata";
    private static final String CACHE_CONTROL_PATH = "/oauth/cache-control";
    private static final String RESPONSE_DATE = "Wed, 21 Oct 2015 07:28:00 GMT";
    private static final String CLAUDE_CODE_METADATA_PATH = "/oauth/claude-code-client-metadata";
    private static final String NEAR_MISS_PATH = "/oauth/near-miss/";
    private static final String REDIRECT_PATH = "/oauth/redirect/";
    private static final String REDIRECT_WITHOUT_LOCATION_PATH = "/oauth/redirect-without-location";
    private static final String REDIRECT_TARGET_PATH = "/oauth/redirect-target";
    private static final String STATUS_PATH = "/oauth/status/";
    private static final String BODY_PATH = "/oauth/body/";
    private static final String DOCUMENT_PATH = "/d/";
    private static final String TEXT_PATH = "/t/";
    private static final String CLIENT_ID_PLACEHOLDER = "CLIENT_ID";
    private static final String CONTENT_TYPE_PATH = "/oauth/content-type/";
    private static final String FORGED_PATH = "/oauth/forged-error";
    private static final String EMPTY_BODY_PATH = "/oauth/empty-client-metadata";
    private static final String EVENT_LOOP_PATH = "/oauth/event-loop";

    private static final String CLIENT_ID_MISMATCH = "The client_id of the client metadata document is not exactly equal to the URL it was fetched from (simple string comparison)";
    private static final String MISSING_CLIENT_ID = "The client metadata document has no client_id; it must be equal to the URL the document is published at";

    @Test
    void blockingClientFetchesClientMetadata(EmbeddedServer server, ClientMetadataHttpClient client) {
        String clientId = server.getURL() + METADATA_PATH;
        assertEquals(expectedMetadata(clientId), client.clientMetadata(clientId));
    }

    @Test
    void reactiveClientFetchesClientMetadata(EmbeddedServer server, ReactiveClientMetadataHttpClient client) {
        String clientId = server.getURL() + METADATA_PATH;
        assertEquals(expectedMetadata(clientId), Mono.from(client.clientMetadata(clientId)).block());
    }

    @Test
    void returnsCacheControlAgeAndDateFromTheSameFetch(EmbeddedServer server, ReactiveClientMetadataHttpClient client,
                                                       ClientMetadataHttpClient blockingClient, RequestCounter counter) {
        String clientId = server.getURL() + CACHE_CONTROL_PATH;
        ClientMetadataResponse expected = new ClientMetadataResponse(expectedMetadata(clientId),
            List.of("private, max-age=60", "must-revalidate"), "55", RESPONSE_DATE);
        int before = counter.metadataRequests.get();
        assertEquals(expected, Mono.from(client.clientMetadataResponse(clientId)).block());
        assertEquals(before + 1, counter.metadataRequests.get());
        assertEquals(expected, blockingClient.clientMetadataResponse(clientId));
        assertEquals(before + 2, counter.metadataRequests.get());
        assertEquals(expected.metadata(), blockingClient.clientMetadata(clientId));
    }

    @Test
    void returnsEmptyCacheControlAndNoAgeOrDateWhenAbsent(EmbeddedServer server, ReactiveClientMetadataHttpClient client, ClientMetadataHttpClient blockingClient) {
        String clientId = server.getURL() + METADATA_PATH;
        ClientMetadataResponse expected = new ClientMetadataResponse(expectedMetadata(clientId), List.of());
        assertEquals(expected, Mono.from(client.clientMetadataResponse(clientId)).block());
        assertEquals(expected, blockingClient.clientMetadataResponse(clientId));
    }

    @Test
    void rejectsInvalidMetadataBeforeReturningCacheDirectives(EmbeddedServer server, ReactiveClientMetadataHttpClient client,
                                                              ClientMetadataHttpClient blockingClient) {
        String clientId = server.getURL() + NEAR_MISS_PATH + "encoded";
        assertEquals(Reason.CLIENT_ID_MISMATCH, assertThrows(InvalidClientMetadataException.class,
            () -> Mono.from(client.clientMetadataResponse(clientId)).block()).getReason());
        assertEquals(Reason.CLIENT_ID_MISMATCH, assertThrows(InvalidClientMetadataException.class,
            () -> blockingClient.clientMetadataResponse(clientId)).getReason());
    }

    /**
     * The real world Claude Code document declares {@code https://claude.ai/oauth/claude-code-client-metadata} as its
     * client_id, which is not the URL of the copy served by the embedded server.
     */
    @Test
    void rejectsDocumentWhoseClientIdIsNotTheUrlItWasFetchedFrom(EmbeddedServer server, ReactiveClientMetadataHttpClient client) {
        InvalidClientMetadataException e = assertThrows(InvalidClientMetadataException.class,
            () -> Mono.from(client.clientMetadata(server.getURL() + CLAUDE_CODE_METADATA_PATH)).block());
        assertEquals(Reason.CLIENT_ID_MISMATCH, e.getReason());
        assertEquals(CLIENT_ID_MISMATCH, e.getMessage());
        assertEquals("https://claude.ai/oauth/claude-code-client-metadata", e.getDocumentClientId());
        assertNull(e.getCause());
    }

    /**
     * The comparison is a simple string comparison: a client_id which differs from the URL only in a way that URL
     * normalization would ignore is still a mismatch.
     */
    @ParameterizedTest
    @ValueSource(strings = {"trailing-slash", "path-case", "host-case", "query", "scheme", "default-port", "encoded"})
    void rejectsClientIdWhichDiffersOnlySlightlyFromTheUrl(String variant, EmbeddedServer server, ReactiveClientMetadataHttpClient client) {
        String clientId = server.getURL() + NEAR_MISS_PATH + variant;
        InvalidClientMetadataException e = assertThrows(InvalidClientMetadataException.class,
            () -> Mono.from(client.clientMetadata(clientId)).block());
        assertEquals(Reason.CLIENT_ID_MISMATCH, e.getReason());
        assertEquals(nearMiss(clientId, variant), e.getDocumentClientId());
        assertFalse(clientId.equals(e.getDocumentClientId()));
    }

    @Test
    void rejectsDocumentWithoutClientId(EmbeddedServer server, ReactiveClientMetadataHttpClient client) {
        InvalidClientMetadataException e = assertThrows(InvalidClientMetadataException.class,
            () -> Mono.from(client.clientMetadata(server.getURL() + BODY_PATH + "missing-client-id")).block());
        assertEquals(Reason.MISSING_CLIENT_ID, e.getReason());
        assertEquals(MISSING_CLIENT_ID, e.getMessage());
        assertNull(e.getDocumentClientId());
    }

    @Test
    void rejectsEmptyJsonObject(EmbeddedServer server, ReactiveClientMetadataHttpClient client) {
        InvalidClientMetadataException e = assertThrows(InvalidClientMetadataException.class,
            () -> Mono.from(client.clientMetadata(server.getURL() + BODY_PATH + "empty-object")).block());
        assertEquals(Reason.MISSING_CLIENT_ID, e.getReason());
    }

    @ParameterizedTest
    @ValueSource(strings = {"malformed", "array", "wrong-type", "null", "numeric-client-id", "array-client-id", "boolean-client-id", "object-client-id", "nested", "unquoted-secret"})
    void signalsUnreadableDocument(String variant, EmbeddedServer server, ReactiveClientMetadataHttpClient client) {
        InvalidClientMetadataException e = assertThrows(InvalidClientMetadataException.class,
            () -> Mono.from(client.clientMetadata(server.getURL() + BODY_PATH + variant)).block());
        assertEquals(Reason.UNREADABLE_DOCUMENT, e.getReason());
        assertEquals("The client metadata document is not a valid JSON document", e.getMessage());
        // a cause could contain text of the document
        assertNull(e.getCause());
    }

    @Test
    void rejectsEmptyDocument(EmbeddedServer server, ReactiveClientMetadataHttpClient client) {
        InvalidClientMetadataException e = assertThrows(InvalidClientMetadataException.class,
            () -> Mono.from(client.clientMetadata(server.getURL() + BODY_PATH + "empty")).block());
        assertEquals(Reason.NO_DOCUMENT, e.getReason());
    }

    @ParameterizedTest
    @ValueSource(strings = {"text/html", "text/plain", "application/json-seq", "application/xml", "text/vnd.x+json", "application/x-json", "nonsense", "",
        "application/x, text/y+json", "application/json, text/html", "text/html, application/json", "application/json,application/json"})
    void rejectsContentTypesWhichAreNotJson(String contentType, EmbeddedServer server, ReactiveClientMetadataHttpClient client) {
        InvalidClientMetadataException e = assertThrows(InvalidClientMetadataException.class,
            () -> Mono.from(client.clientMetadata(contentTypeClientId(server, contentType))).block());
        assertEquals(Reason.UNSUPPORTED_CONTENT_TYPE, e.getReason());
    }

    @ParameterizedTest
    @ValueSource(strings = {"application/json", "application/json; charset=utf-8", "Application/JSON", "application/client-metadata+json",
        "application/json; profile=\"a,b\""})
    void acceptsJsonContentTypes(String contentType, EmbeddedServer server, ReactiveClientMetadataHttpClient client) {
        String clientId = contentTypeClientId(server, contentType);
        ClientMetadata metadata = Mono.from(client.clientMetadata(clientId)).block();
        assertEquals(clientId, metadata.clientId());
    }

    private static String contentTypeClientId(EmbeddedServer server, String contentType) {
        return server.getURL() + CONTENT_TYPE_PATH + "x" + HexFormat.of().formatHex(contentType.getBytes(StandardCharsets.UTF_8));
    }

    @ParameterizedTest
    @ValueSource(ints = {201, 202, 203, 206})
    void rejectsSuccessfulStatusOtherThan200(int status, EmbeddedServer server, ReactiveClientMetadataHttpClient client) {
        InvalidClientMetadataException e = assertThrows(InvalidClientMetadataException.class,
            () -> Mono.from(client.clientMetadata(server.getURL() + STATUS_PATH + status)).block());
        assertEquals(Reason.UNEXPECTED_STATUS, e.getReason());
        assertEquals("The client identifier URL responded with the status " + status + "; the status must be 200", e.getMessage());
        assertEquals(status, e.getStatus());
    }

    /**
     * A client metadata document is a few kilobytes. A larger response is not read.
     */
    @Test
    void signalsDocumentLargerThan64KiB(EmbeddedServer server, ReactiveClientMetadataHttpClient client) {
        InvalidClientMetadataException e = assertThrows(InvalidClientMetadataException.class,
            () -> Mono.from(client.clientMetadata(server.getURL() + BODY_PATH + "oversized")).block());
        assertEquals(Reason.TOO_LARGE, e.getReason());
        assertEquals("The client metadata document is too large", e.getMessage());
    }

    @ParameterizedTest
    @MethodSource("documentsWithSharedSecrets")
    void rejectsSharedSecrets(String properties, EmbeddedServer server, ReactiveClientMetadataHttpClient client, ClientMetadataHttpClient blockingClient) {
        String clientId = documentClientId(server, properties);
        assertSharedSecret(assertThrows(InvalidClientMetadataException.class, () -> Mono.from(client.clientMetadata(clientId)).block()));
        assertSharedSecret(assertThrows(InvalidClientMetadataException.class, () -> blockingClient.clientMetadata(clientId)));
    }

    static List<String> documentsWithSharedSecrets() {
        return SharedSecretsTest.FORBIDDEN;
    }

    private static void assertSharedSecret(InvalidClientMetadataException e) {
        assertEquals(Reason.SHARED_SECRET, e.getReason());
        assertEquals("The client metadata document must not contain a shared secret, a symmetric key, or an authentication method based on a shared secret", e.getMessage());
        assertNull(e.getCause());
        assertNull(e.getDocumentClientId());
    }

    @ParameterizedTest
    @MethodSource("documentsWithoutSharedSecrets")
    void acceptsDocumentsWithoutSharedSecrets(String properties, EmbeddedServer server, ReactiveClientMetadataHttpClient client, ClientMetadataHttpClient blockingClient) {
        String clientId = documentClientId(server, properties);
        assertEquals(clientId, Mono.from(client.clientMetadata(clientId)).block().clientId());
        assertEquals(clientId, blockingClient.clientMetadata(clientId).clientId());
    }

    static List<String> documentsWithoutSharedSecrets() {
        return SharedSecretsTest.ALLOWED;
    }

    private static final String PUBLIC_RSA_KEY = "{\"kty\":\"RSA\",\"e\":\"AQAB\",\"n\":\"nj3Y\"}";
    private static final String PUBLIC_AKP_KEY = "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"pub\":\"unH5\"}";
    private static final String PUBLIC_EC_KEY = "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"f83O\",\"y\":\"x_FE\"}";

    @ParameterizedTest
    @ValueSource(strings = {
        "\"jwks\":{\"keys\":[" + PUBLIC_RSA_KEY + "]}",
        "\"jwks\":{\"keys\":[" + PUBLIC_RSA_KEY + "," + PUBLIC_EC_KEY + "]}",
        "\"jwks\":{\"keys\":[" + PUBLIC_AKP_KEY + "]}",
        "\"jwks_uri\":\"https://example.org/jwks\"",
        "\"jwks\":null",
        "\"jwks_uri\":null"
    })
    void acceptsPublicKeys(String properties, EmbeddedServer server, ReactiveClientMetadataHttpClient client, ClientMetadataHttpClient blockingClient) {
        String clientId = documentClientId(server, properties);
        assertEquals(clientId, Mono.from(client.clientMetadata(clientId)).block().clientId());
        assertEquals(clientId, blockingClient.clientMetadata(clientId).clientId());
    }

    @ParameterizedTest
    @ValueSource(strings = {"d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"})
    void rejectsPrivateKeyMaterial(String member, EmbeddedServer server, ReactiveClientMetadataHttpClient client, ClientMetadataHttpClient blockingClient) {
        String privateKey = PUBLIC_RSA_KEY.replace("}", ",\"" + member + "\":\"x\"}");
        String clientId = documentClientId(server, "\"jwks\":{\"keys\":[" + PUBLIC_EC_KEY + "," + privateKey + "]}");
        for (InvalidClientMetadataException e : List.of(
            assertThrows(InvalidClientMetadataException.class, () -> Mono.from(client.clientMetadata(clientId)).block()),
            assertThrows(InvalidClientMetadataException.class, () -> blockingClient.clientMetadata(clientId)))) {
            assertEquals(Reason.PRIVATE_KEY, e.getReason());
            assertEquals("The client metadata document must not contain private key material", e.getMessage());
            assertNull(e.getCause());
        }
    }

    /**
     * RFC 9964: an ML-DSA key pair, whose private key is the priv member.
     */
    @Test
    void rejectsAPrivateAkpKey(EmbeddedServer server, ReactiveClientMetadataHttpClient client, ClientMetadataHttpClient blockingClient) {
        String clientId = documentClientId(server, "\"jwks\":{\"keys\":[" + PUBLIC_AKP_KEY.replace("}", ",\"priv\":\"x\"}") + "]}");
        for (InvalidClientMetadataException e : List.of(
            assertThrows(InvalidClientMetadataException.class, () -> Mono.from(client.clientMetadata(clientId)).block()),
            assertThrows(InvalidClientMetadataException.class, () -> blockingClient.clientMetadata(clientId)))) {
            assertEquals(Reason.PRIVATE_KEY, e.getReason());
        }
    }

    /**
     * RFC 7517: a JWK Set has a keys array of JWKs, which have a kty.
     */
    @ParameterizedTest
    @FieldSource("io.micronaut.security.oauth2.client.metadata.SharedSecretsTest#MALFORMED_JWK_SETS")
    void rejectsAMalformedJwkSet(String properties, EmbeddedServer server, ReactiveClientMetadataHttpClient client, ClientMetadataHttpClient blockingClient) {
        String clientId = documentClientId(server, properties);
        assertEquals(Reason.UNREADABLE_DOCUMENT, assertThrows(InvalidClientMetadataException.class, () -> Mono.from(client.clientMetadata(clientId)).block()).getReason());
        assertEquals(Reason.UNREADABLE_DOCUMENT, assertThrows(InvalidClientMetadataException.class, () -> blockingClient.clientMetadata(clientId)).getReason());
    }

    /**
     * RFC 7591, Section 2.2: a language-tagged variant is checked like the property.
     */
    @Test
    void rejectsAPrivateKeyInALanguageTaggedVariant(EmbeddedServer server, ReactiveClientMetadataHttpClient client, ClientMetadataHttpClient blockingClient) {
        String clientId = documentClientId(server, "\"jwks\":{\"keys\":[" + PUBLIC_RSA_KEY + "]},\"jwks#fr\":{\"keys\":[" + PUBLIC_RSA_KEY.replace("}", ",\"d\":\"x\"}") + "]}");
        assertEquals(Reason.PRIVATE_KEY, assertThrows(InvalidClientMetadataException.class, () -> Mono.from(client.clientMetadata(clientId)).block()).getReason());
        assertEquals(Reason.PRIVATE_KEY, assertThrows(InvalidClientMetadataException.class, () -> blockingClient.clientMetadata(clientId)).getReason());
    }

    /**
     * RFC 7591, Section 2.2: the language-tagged values are dropped, and the values without a tag are returned.
     */
    @Test
    void dropsLanguageTaggedValues(EmbeddedServer server, ReactiveClientMetadataHttpClient client, ClientMetadataHttpClient blockingClient) {
        String clientId = documentClientId(server, "\"client_name#fr\":\"Mon client\",\"client_name\":\"My client\",\"tos_uri#ja-Jpan-JP\":\"https://example.org/ja\",\"client_uri#fr\":1");
        for (ClientMetadata metadata : List.of(Mono.from(client.clientMetadata(clientId)).block(), blockingClient.clientMetadata(clientId))) {
            assertEquals(clientId, metadata.clientId());
            assertEquals("My client", metadata.clientName());
            assertNull(metadata.tosUri());
            assertNull(metadata.clientUri());
        }
    }

    /**
     * Section 4.1 of the draft: both must not be present, whatever their values.
     */
    @ParameterizedTest
    @ValueSource(strings = {
        "\"jwks\":{\"keys\":[" + PUBLIC_RSA_KEY + "]},\"jwks_uri\":\"https://example.org/jwks\"",
        "\"jwks\":null,\"jwks_uri\":\"https://example.org/jwks\"",
        "\"jwks\":{\"keys\":[" + PUBLIC_RSA_KEY + "]},\"jwks_uri\":null"
    })
    void rejectsBothJwksAndJwksUri(String properties, EmbeddedServer server, ReactiveClientMetadataHttpClient client, ClientMetadataHttpClient blockingClient) {
        String clientId = documentClientId(server, properties);
        for (InvalidClientMetadataException e : List.of(
            assertThrows(InvalidClientMetadataException.class, () -> Mono.from(client.clientMetadata(clientId)).block()),
            assertThrows(InvalidClientMetadataException.class, () -> blockingClient.clientMetadata(clientId)))) {
            assertEquals(Reason.CONFLICTING_KEY_SOURCES, e.getReason());
            assertEquals("The client metadata document must not have both jwks and jwks_uri", e.getMessage());
        }
    }

    /**
     * Section 5 of the draft: a client which declares only the methods it supports is not a client without a method.
     */
    @Test
    void returnsTheMethodsSupported(EmbeddedServer server, ReactiveClientMetadataHttpClient client, ClientMetadataHttpClient blockingClient) {
        String clientId = documentClientId(server, "\"token_endpoint_auth_methods_supported\":[\"private_key_jwt\"],\"jwks_uri\":\"https://example.org/jwks\"");
        for (ClientMetadata metadata : List.of(Mono.from(client.clientMetadata(clientId)).block(), blockingClient.clientMetadata(clientId))) {
            assertEquals(List.of("private_key_jwt"), metadata.tokenEndpointAuthMethodsSupported());
            assertNull(metadata.tokenEndpointAuthMethod());
        }
        ClientMetadata none = Mono.from(client.clientMetadata(documentClientId(server, ""))).block();
        assertNull(none.tokenEndpointAuthMethodsSupported());
        assertNull(none.tokenEndpointAuthMethod());
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "\"token_endpoint_auth_method\":\"private_key_jwt\",\"token_endpoint_auth_methods_supported\":[\"private_key_jwt\"]",
        "\"token_endpoint_auth_method\":\"none\",\"token_endpoint_auth_methods_supported\":[\"none\",\"private_key_jwt\"]",
        "\"token_endpoint_auth_method\":\"none\"",
        "\"token_endpoint_auth_methods_supported\":[]"
    })
    void acceptsConsistentAuthenticationMethods(String properties, EmbeddedServer server, ReactiveClientMetadataHttpClient client) {
        String clientId = documentClientId(server, properties);
        assertEquals(clientId, Mono.from(client.clientMetadata(clientId)).block().clientId());
    }

    /**
     * Section 4.3 of the draft: the caller verifies the software statement, so it gets it as it is in the document.
     */
    @Test
    void returnsTheSoftwareStatementUnverified(EmbeddedServer server, ReactiveClientMetadataHttpClient client, ClientMetadataHttpClient blockingClient) {
        String statement = "eyJhbGciOiJub25lIn0.eyJjbGllbnRfc2VjcmV0IjoieCJ9.";
        String clientId = documentClientId(server, "\"software_statement\":\"" + statement + "\"");
        assertEquals(statement, Mono.from(client.clientMetadata(clientId)).block().softwareStatement());
        assertEquals(statement, blockingClient.clientMetadata(clientId).softwareStatement());
        assertNull(Mono.from(client.clientMetadata(documentClientId(server, ""))).block().softwareStatement());
        assertEquals(Reason.UNREADABLE_DOCUMENT, assertThrows(InvalidClientMetadataException.class,
            () -> Mono.from(client.clientMetadata(documentClientId(server, "\"software_statement\":{}"))).block()).getReason());
    }

    /**
     * Authentication defaults apply only to omitted fields.
     */
    @ParameterizedTest
    @ValueSource(strings = {
        "\"token_endpoint_auth_signing_alg\":null",
        "\"token_endpoint_auth_signing_alg_values_supported\":null",
        "\"token_endpoint_auth_method\":null",
        "\"token_endpoint_auth_methods_supported\":null",
        "\"token_endpoint_auth_method\":null,\"token_endpoint_auth_methods_supported\":[\"none\"]",
        "\"token_endpoint_auth_method\":\"none\",\"token_endpoint_auth_methods_supported\":null"
    })
    void rejectsNullAuthenticationProperties(String properties, EmbeddedServer server, ReactiveClientMetadataHttpClient client, ClientMetadataHttpClient blockingClient) {
        String clientId = documentClientId(server, properties);
        assertEquals(Reason.UNREADABLE_DOCUMENT, assertThrows(InvalidClientMetadataException.class, () -> Mono.from(client.clientMetadata(clientId)).block()).getReason());
        assertEquals(Reason.UNREADABLE_DOCUMENT, assertThrows(InvalidClientMetadataException.class, () -> blockingClient.clientMetadata(clientId)).getReason());
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "\"token_endpoint_auth_method\":\"none\",\"token_endpoint_auth_methods_supported\":[\"private_key_jwt\"]",
        "\"token_endpoint_auth_method\":\"private_key_jwt\",\"token_endpoint_auth_methods_supported\":[]",
        "\"token_endpoint_auth_method\":\"Private_Key_JWT\",\"token_endpoint_auth_methods_supported\":[\"private_key_jwt\"]"
    })
    void rejectsAMethodWhichIsNotSupported(String properties, EmbeddedServer server, ReactiveClientMetadataHttpClient client, ClientMetadataHttpClient blockingClient) {
        String clientId = documentClientId(server, properties);
        for (InvalidClientMetadataException e : List.of(
            assertThrows(InvalidClientMetadataException.class, () -> Mono.from(client.clientMetadata(clientId)).block()),
            assertThrows(InvalidClientMetadataException.class, () -> blockingClient.clientMetadata(clientId)))) {
            assertEquals(Reason.INCONSISTENT_AUTH_METHODS, e.getReason());
            assertEquals("The token_endpoint_auth_method of the client metadata document must be one of its token_endpoint_auth_methods_supported", e.getMessage());
        }
    }

    /**
     * The JWS algorithm none is never acceptable for client authentication, whatever its case.
     */
    @ParameterizedTest
    @ValueSource(strings = {
        "\"token_endpoint_auth_signing_alg\":\"none\"",
        "\"token_endpoint_auth_signing_alg\":\"None\"",
        "\"token_endpoint_auth_signing_alg\":\"NONE\"",
        "\"token_endpoint_auth_signing_alg_values_supported\":[\"RS256\",\"none\"]"
    })
    void rejectsTheNoneSigningAlg(String properties, EmbeddedServer server, ReactiveClientMetadataHttpClient client, ClientMetadataHttpClient blockingClient) {
        String clientId = documentClientId(server, properties);
        for (InvalidClientMetadataException e : List.of(
            assertThrows(InvalidClientMetadataException.class, () -> Mono.from(client.clientMetadata(clientId)).block()),
            assertThrows(InvalidClientMetadataException.class, () -> blockingClient.clientMetadata(clientId)))) {
            assertEquals(Reason.NONE_SIGNING_ALG, e.getReason());
            assertEquals("The client metadata document must not specify none as a client authentication signing algorithm", e.getMessage());
            assertNull(e.getCause());
            assertNull(e.getDocumentClientId());
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "",
        "\"token_endpoint_auth_signing_alg\":\"RS256\"",
        "\"token_endpoint_auth_signing_alg\":\"ES256\"",
        "\"token_endpoint_auth_signing_alg\":\"none \"",
        "\"token_endpoint_auth_signing_alg\":\"\""
    })
    void returnsTheSigningAlg(String properties, EmbeddedServer server, ReactiveClientMetadataHttpClient client, ClientMetadataHttpClient blockingClient) {
        String clientId = documentClientId(server, properties);
        String expected = properties.contains(":\"") ? properties.substring(properties.indexOf(":\"") + 2, properties.length() - 1) : null;
        assertEquals(expected, Mono.from(client.clientMetadata(clientId)).block().tokenEndpointAuthSigningAlg());
        assertEquals(expected, blockingClient.clientMetadata(clientId).tokenEndpointAuthSigningAlg());
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = "ES256")
    void returnsSupportedSigningAlgorithms(@Nullable String selected, EmbeddedServer server, ReactiveClientMetadataHttpClient client,
                                           ClientMetadataHttpClient blockingClient) {
        String properties = "\"token_endpoint_auth_signing_alg_values_supported\":[\"RS256\",\"ES256\"]";
        if (selected != null) {
            properties += ",\"token_endpoint_auth_signing_alg\":\"" + selected + "\"";
        }
        String clientId = documentClientId(server, properties);
        for (ClientMetadata metadata : List.of(Mono.from(client.clientMetadata(clientId)).block(), blockingClient.clientMetadata(clientId))) {
            assertEquals(List.of("RS256", "ES256"), metadata.tokenEndpointAuthSigningAlgValuesSupported());
            assertEquals(selected, metadata.tokenEndpointAuthSigningAlg());
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"[]", "[\"RS256\"]", "[\"es256\"]"})
    void rejectsInconsistentSigningAlgorithms(String algorithms, EmbeddedServer server, ReactiveClientMetadataHttpClient client,
                                             ClientMetadataHttpClient blockingClient) {
        String clientId = documentClientId(server, "\"token_endpoint_auth_signing_alg\":\"ES256\","
            + "\"token_endpoint_auth_signing_alg_values_supported\":" + algorithms);
        assertEquals(Reason.INCONSISTENT_SIGNING_ALGS, assertThrows(InvalidClientMetadataException.class,
            () -> Mono.from(client.clientMetadata(clientId)).block()).getReason());
        assertEquals(Reason.INCONSISTENT_SIGNING_ALGS, assertThrows(InvalidClientMetadataException.class,
            () -> blockingClient.clientMetadata(clientId)).getReason());
    }

    /**
     * A shared secret is reported before an inconsistent method, which is reported before the none signing algorithm.
     */
    @Test
    void checksSharedSecretsBeforeTheAuthenticationMethods(EmbeddedServer server, ReactiveClientMetadataHttpClient client) {
        String sharedSecret = documentClientId(server,
            "\"token_endpoint_auth_method\":\"client_secret_basic\",\"token_endpoint_auth_methods_supported\":[\"none\"],\"token_endpoint_auth_signing_alg\":\"none\"");
        assertEquals(Reason.SHARED_SECRET, assertThrows(InvalidClientMetadataException.class, () -> Mono.from(client.clientMetadata(sharedSecret)).block()).getReason());
        String both = documentClientId(server,
            "\"token_endpoint_auth_method\":\"private_key_jwt\",\"token_endpoint_auth_methods_supported\":[\"none\"],\"token_endpoint_auth_signing_alg\":\"none\"");
        assertEquals(Reason.INCONSISTENT_AUTH_METHODS, assertThrows(InvalidClientMetadataException.class, () -> Mono.from(client.clientMetadata(both)).block()).getReason());
    }

    /**
     * A document with another client_id says nothing about the client, and one with wrong types is not read.
     */
    @Test
    void checksSharedSecretsAfterTheTypesAndTheClientId(EmbeddedServer server, ReactiveClientMetadataHttpClient client) {
        assertReason(Reason.CLIENT_ID_MISMATCH, "mismatch-and-secret", server, client);
        assertReason(Reason.MISSING_CLIENT_ID, "missing-and-secret", server, client);
        assertReason(Reason.UNREADABLE_DOCUMENT, "wrong-type-and-secret", server, client);
    }

    /**
     * RFC 8259, Section 2: a JSON text is one value, with whitespace around it. The JSON mapper would read the first value.
     */
    @ParameterizedTest
    @ValueSource(strings = {
        "{\"client_id\":\"CLIENT_ID\"}{\"client_id\":\"CLIENT_ID\"}",
        "{\"client_id\":\"CLIENT_ID\"} {\"client_name\":\"Other\"}",
        "{\"client_id\":\"CLIENT_ID\"}[]",
        "{\"client_id\":\"CLIENT_ID\"}1",
        "{\"client_id\":\"CLIENT_ID\"}\"x\"",
        "{\"client_id\":\"CLIENT_ID\"}null",
        "{\"client_id\":\"CLIENT_ID\"}\n{\"client_secret\":\"fixture\"}",
        "{\"client_id\":\"CLIENT_ID\"},",
        "{\"client_id\":\"CLIENT_ID\"}/* comment */",
        "{\"client_id\":\"CLIENT_ID\"}// comment",
        "\uFEFF{\"client_id\":\"CLIENT_ID\"}",
        "{\"client_id\":\"CLIENT_ID\"}\u00A0"
    })
    void rejectsADocumentWhichIsNotASingleObject(String text, EmbeddedServer server, ReactiveClientMetadataHttpClient client, ClientMetadataHttpClient blockingClient) {
        String clientId = textClientId(server, text);
        assertEquals(Reason.UNREADABLE_DOCUMENT, assertThrows(InvalidClientMetadataException.class, () -> Mono.from(client.clientMetadata(clientId)).block()).getReason());
        assertEquals(Reason.UNREADABLE_DOCUMENT, assertThrows(InvalidClientMetadataException.class, () -> blockingClient.clientMetadata(clientId)).getReason());
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "{\"client_id\":\"CLIENT_ID\"}",
        " \t\r\n{\"client_id\":\"CLIENT_ID\",\"client_name\":\"}{\"} \t\r\n"
    })
    void acceptsWhitespaceAroundTheDocument(String text, EmbeddedServer server, ReactiveClientMetadataHttpClient client, ClientMetadataHttpClient blockingClient) {
        String clientId = textClientId(server, text);
        assertEquals(clientId, Mono.from(client.clientMetadata(clientId)).block().clientId());
        assertEquals(clientId, blockingClient.clientMetadata(clientId).clientId());
    }

    private static String textClientId(EmbeddedServer server, String text) {
        return server.getURL() + TEXT_PATH + "x" + HexFormat.of().formatHex(text.getBytes(StandardCharsets.UTF_8));
    }

    private static void assertReason(Reason reason, String variant, EmbeddedServer server, ReactiveClientMetadataHttpClient client) {
        InvalidClientMetadataException e = assertThrows(InvalidClientMetadataException.class,
            () -> Mono.from(client.clientMetadata(server.getURL() + BODY_PATH + variant)).block());
        assertEquals(reason, e.getReason());
    }

    private static String documentClientId(EmbeddedServer server, String properties) {
        return server.getURL() + DOCUMENT_PATH + "x" + HexFormat.of().formatHex(properties.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void blockingClientPropagatesErrors(EmbeddedServer server, ClientMetadataHttpClient client) {
        InvalidClientMetadataException mismatch = assertThrows(InvalidClientMetadataException.class,
            () -> client.clientMetadata(server.getURL() + CLAUDE_CODE_METADATA_PATH));
        assertEquals(Reason.CLIENT_ID_MISMATCH, mismatch.getReason());

        InvalidClientMetadataException redirect = assertThrows(InvalidClientMetadataException.class,
            () -> client.clientMetadata(server.getURL() + REDIRECT_PATH + "302"));
        assertEquals(Reason.REDIRECT, redirect.getReason());

        InvalidClientMetadataException invalidUrl = assertThrows(InvalidClientMetadataException.class,
            () -> client.clientMetadata("https://example.org/"));
        assertEquals(Reason.INVALID_CLIENT_ID_URL, invalidUrl.getReason());

        InvalidClientMetadataException serverError = assertThrows(InvalidClientMetadataException.class,
            () -> client.clientMetadata(server.getURL() + STATUS_PATH + "500"));
        assertEquals(Reason.UNEXPECTED_STATUS, serverError.getReason());
    }

    /**
     * The client must not be called on an event loop thread, where blocking is not allowed.
     */
    @Test
    void blockingClientFailsOnEventLoop(EmbeddedServer server, RequestCounter counter) throws InterruptedException {
        // the endpoint calls the blocking client on the event loop and answers with the type of the exception
        try (HttpClient httpClient = HttpClient.create(server.getURL())) {
            int before = counter.metadataRequests.get();
            assertEquals(IllegalStateException.class.getName(), httpClient.toBlocking().retrieve(EVENT_LOOP_PATH));
            Thread.sleep(300);
            assertEquals(before, counter.metadataRequests.get(), "The document must not be fetched");
        }
    }

    @ParameterizedTest
    @ValueSource(ints = {300, 301, 302, 303, 304, 307, 308})
    void doesNotFollowRedirects(int status, EmbeddedServer server, ReactiveClientMetadataHttpClient client, RequestCounter counter) {
        InvalidClientMetadataException e = assertThrows(InvalidClientMetadataException.class,
            () -> Mono.from(client.clientMetadata(server.getURL() + REDIRECT_PATH + status)).block());
        assertEquals(Reason.REDIRECT, e.getReason());
        assertEquals("The client identifier URL responded with a redirect (" + status + "). Redirects are not followed; publish the client metadata document at the client identifier URL itself", e.getMessage());
        assertEquals(status, e.getStatus());
        assertEquals(0, counter.redirectTargetRequests.get(), "The redirect target must not be requested");
    }

    @Test
    void reportsRedirectWithoutLocation(EmbeddedServer server, ReactiveClientMetadataHttpClient client) {
        InvalidClientMetadataException e = assertThrows(InvalidClientMetadataException.class,
            () -> Mono.from(client.clientMetadata(server.getURL() + REDIRECT_WITHOUT_LOCATION_PATH)).block());
        assertEquals(Reason.REDIRECT, e.getReason());
    }

    /**
     * Section 6.1 of the draft: a caller can tell a temporary failure from a terminal one.
     */
    @Test
    void tellsTheStatusApart(EmbeddedServer server, ReactiveClientMetadataHttpClient client, ClientMetadataHttpClient blockingClient) {
        for (int status : List.of(503, 429, 404, 410)) {
            String clientId = server.getURL() + STATUS_PATH + status;
            assertEquals(status, assertThrows(InvalidClientMetadataException.class, () -> Mono.from(client.clientMetadata(clientId)).block()).getStatus());
            assertEquals(status, assertThrows(InvalidClientMetadataException.class, () -> blockingClient.clientMetadata(clientId)).getStatus());
        }
    }

    @Test
    void hasNoStatusWhenItIsNotTheReason(EmbeddedServer server, ReactiveClientMetadataHttpClient client) {
        for (String path : List.of(CLAUDE_CODE_METADATA_PATH, BODY_PATH + "malformed", BODY_PATH + "missing-client-id")) {
            assertNull(assertThrows(InvalidClientMetadataException.class, () -> Mono.from(client.clientMetadata(server.getURL() + path)).block()).getStatus(), path);
        }
        assertNull(assertThrows(InvalidClientMetadataException.class, () -> Mono.from(client.clientMetadata("http://localhost:" + SocketUtils.findAvailableTcpPort() + METADATA_PATH)).block()).getStatus());
    }

    @ParameterizedTest
    @ValueSource(ints = {400, 404, 500})
    void signalsErrorStatus(int status, EmbeddedServer server, ReactiveClientMetadataHttpClient client) {
        assertUnexpectedStatus(status, STATUS_PATH + status, server, client);
    }

    /**
     * The body of an error response, which the HTTP client uses as the message of its exception, is not exposed.
     */
    @Test
    void doesNotExposeTheBodyOfAnErrorResponse(EmbeddedServer server, ReactiveClientMetadataHttpClient client) {
        assertUnexpectedStatus(500, FORGED_PATH, server, client);
    }

    private static void assertUnexpectedStatus(int status, String path, EmbeddedServer server, ReactiveClientMetadataHttpClient client) {
        InvalidClientMetadataException e = assertThrows(InvalidClientMetadataException.class,
            () -> Mono.from(client.clientMetadata(server.getURL() + path)).block());
        assertEquals(Reason.UNEXPECTED_STATUS, e.getReason());
        assertEquals("The client identifier URL responded with the status " + status + "; the status must be 200", e.getMessage());
        assertEquals(status, e.getStatus());
        assertNull(e.getCause());
    }

    @Test
    void signalsConnectionFailure(ReactiveClientMetadataHttpClient client) {
        InvalidClientMetadataException e = assertThrows(InvalidClientMetadataException.class,
            () -> Mono.from(client.clientMetadata("http://localhost:" + SocketUtils.findAvailableTcpPort() + METADATA_PATH)).block());
        assertEquals(Reason.UNREACHABLE, e.getReason());
        assertEquals("The client metadata document cannot be fetched", e.getMessage());
    }

    @Test
    void rejectsNoContent(EmbeddedServer server, ReactiveClientMetadataHttpClient client) {
        InvalidClientMetadataException e = assertThrows(InvalidClientMetadataException.class,
            () -> Mono.from(client.clientMetadata(server.getURL() + EMPTY_BODY_PATH)).block());
        assertEquals(Reason.UNEXPECTED_STATUS, e.getReason());
    }

    @ParameterizedTest
    @MethodSource("invalidClientIdentifiers")
    void rejectsClientIdentifiersWhichAreNotClientMetadataDocumentUrls(String clientId, String expectedMessage, ReactiveClientMetadataHttpClient client) {
        InvalidClientMetadataException e = assertThrows(InvalidClientMetadataException.class, () -> Mono.from(client.clientMetadata(clientId)).block());
        assertEquals(Reason.INVALID_CLIENT_ID_URL, e.getReason());
        assertEquals(expectedMessage, e.getMessage());
        assertNull(e.getDocumentClientId());
    }

    /**
     * Section 3 of the draft: the path must be other than /, unless allow-root-path is enabled.
     */
    @Test
    void rejectsTheRootPathWithoutTheSetting(EmbeddedServer server, ReactiveClientMetadataHttpClient client, ClientMetadataHttpClient blockingClient) {
        String clientId = server.getURL() + "/";
        for (InvalidClientMetadataException e : List.of(
            assertThrows(InvalidClientMetadataException.class, () -> Mono.from(client.clientMetadata(clientId)).block()),
            assertThrows(InvalidClientMetadataException.class, () -> blockingClient.clientMetadata(clientId)))) {
            assertEquals(Reason.INVALID_CLIENT_ID_URL, e.getReason());
            assertEquals("The client identifier URL has no path; the client metadata document must be published at a path such as /client-metadata.json", e.getMessage());
        }
    }

    static Stream<Arguments> invalidClientIdentifiers() {
        return ClientIdUrlTest.invalidClientIdentifiersWithOptOuts();
    }

    private static ClientMetadata expectedMetadata(String clientId) {
        return ClientMetadata.builder()
            .clientId(clientId)
            .redirectUris(List.of("http://localhost/callback", "http://127.0.0.1/callback"))
            .tokenEndpointAuthMethod("none")
            .grantTypes(List.of("authorization_code", "refresh_token"))
            .responseTypes(List.of("code"))
            .clientName("Claude Code")
            .clientUri("https://claude.ai")
            .build();
    }

    /**
     * @param url The URL the document is fetched from
     * @param variant How the client_id of the document differs from the URL
     * @return A client_id that differs from the URL only slightly
     */
    static String nearMiss(String url, String variant) {
        return switch (variant) {
            case "trailing-slash" -> url + "/";
            case "path-case" -> url.replace(NEAR_MISS_PATH, NEAR_MISS_PATH.toUpperCase(Locale.ROOT));
            case "host-case" -> url.replace("localhost", "LOCALHOST");
            case "query" -> url + "?version=1";
            case "scheme" -> url.replace("http://", "https://");
            case "default-port" -> url.replaceFirst(":\\d+/", ":80/");
            case "encoded" -> url.replace("near-miss", "near%2Dmiss");
            default -> throw new IllegalArgumentException(variant);
        };
    }

    @Requires(property = "spec.name", value = "ClientMetadataHttpClientTest")
    @Singleton
    static class RequestCounter {
        final AtomicInteger redirectTargetRequests = new AtomicInteger();
        final AtomicInteger metadataRequests = new AtomicInteger();
    }

    @Requires(property = "spec.name", value = "ClientMetadataHttpClientTest")
    @Controller
    static class ClientMetadataController {
        /**
         * Copy of the real world Claude Code client metadata document.
         *
         * @see <a href="https://claude.ai/oauth/claude-code-client-metadata">Claude Code Client Metadata</a>
         */
        private static final String CLAUDE_CODE_JSON = """
            {"client_id":"https://claude.ai/oauth/claude-code-client-metadata","client_name":"Claude Code","client_uri":"https://claude.ai","redirect_uris":["http://localhost/callback","http://127.0.0.1/callback"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none"}""";
        private static final String CLAUDE_CODE_CLIENT_ID = "https://claude.ai/oauth/claude-code-client-metadata";

        private final RequestCounter counter;
        private final EmbeddedServer embeddedServer;
        private final ClientMetadataHttpClient blockingClient;

        ClientMetadataController(RequestCounter counter, EmbeddedServer embeddedServer, ClientMetadataHttpClient blockingClient) {
            this.counter = counter;
            this.embeddedServer = embeddedServer;
            this.blockingClient = blockingClient;
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get(METADATA_PATH)
        String clientMetadata() {
            counter.metadataRequests.incrementAndGet();
            return withClientId(embeddedServer.getURL() + METADATA_PATH);
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get(CACHE_CONTROL_PATH)
        HttpResponse<String> clientMetadataWithCacheControl() {
            counter.metadataRequests.incrementAndGet();
            return HttpResponse.ok(withClientId(embeddedServer.getURL() + CACHE_CONTROL_PATH))
                .header(HttpHeaders.CACHE_CONTROL, "private, max-age=60")
                .header(HttpHeaders.CACHE_CONTROL, "must-revalidate")
                .header(HttpHeaders.AGE, "55")
                .header(HttpHeaders.DATE, RESPONSE_DATE);
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get(CLAUDE_CODE_METADATA_PATH)
        String claudeCodeClientMetadata() {
            return CLAUDE_CODE_JSON;
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get(NEAR_MISS_PATH + "{variant}")
        String nearMissClientMetadata(@PathVariable String variant) {
            return withClientId(nearMiss(embeddedServer.getURL() + NEAR_MISS_PATH + variant, variant));
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get(value = BODY_PATH + "{variant}", produces = MediaType.APPLICATION_JSON)
        HttpResponse<String> body(@PathVariable String variant) {
            return switch (variant) {
                case "missing-client-id" -> HttpResponse.ok(CLAUDE_CODE_JSON.replace("\"client_id\":\"" + CLAUDE_CODE_CLIENT_ID + "\",", ""));
                case "empty-object" -> HttpResponse.ok("{}");
                case "numeric-client-id" -> HttpResponse.ok("{\"client_id\":123}");
                case "array-client-id" -> HttpResponse.ok("{\"client_id\":[\"" + embeddedServer.getURL() + BODY_PATH + variant + "\"]}");
                case "boolean-client-id" -> HttpResponse.ok("{\"client_id\":true}");
                case "object-client-id" -> HttpResponse.ok("{\"client_id\":{}}");
                case "nested" -> HttpResponse.ok("{\"client_id\":\"" + embeddedServer.getURL() + BODY_PATH + variant + "\",\"x\":" + "[".repeat(30_000) + "]".repeat(30_000) + "}");
                case "mismatch-and-secret" -> HttpResponse.ok("{\"client_id\":\"https://example.org/other\",\"client_secret\":\"fixture\"}");
                case "missing-and-secret" -> HttpResponse.ok("{\"client_secret\":\"fixture\"}");
                case "wrong-type-and-secret" -> HttpResponse.ok("{\"client_id\":1,\"client_secret\":\"fixture\"}");
                case "unquoted-secret" -> HttpResponse.ok("{\"client_secret\":fixture}");
                case "malformed" -> HttpResponse.ok("{\"client_id\": [");
                case "array" -> HttpResponse.ok("[" + CLAUDE_CODE_JSON + "]");
                case "wrong-type" -> HttpResponse.ok("{\"client_id\":\"" + CLAUDE_CODE_CLIENT_ID + "\",\"redirect_uris\":{\"uri\":\"http://localhost/callback\"}}");
                case "oversized" -> HttpResponse.ok(CLAUDE_CODE_JSON.replace("\"client_name\":\"Claude Code\"", "\"client_name\":\"" + "x".repeat(65 * 1024) + "\""));
                case "null" -> HttpResponse.ok("null");
                case "empty" -> HttpResponse.ok("");
                default -> HttpResponse.notFound();
            };
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get(REDIRECT_PATH + "{status}")
        HttpResponse<?> redirect(@PathVariable int status) {
            return HttpResponse.status(HttpStatus.valueOf(status)).header(HttpHeaders.LOCATION, REDIRECT_TARGET_PATH);
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get(REDIRECT_WITHOUT_LOCATION_PATH)
        HttpResponse<?> redirectWithoutLocation() {
            return HttpResponse.status(HttpStatus.FOUND);
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get(REDIRECT_TARGET_PATH)
        String redirectTarget() {
            counter.redirectTargetRequests.incrementAndGet();
            return withClientId(embeddedServer.getURL() + REDIRECT_TARGET_PATH);
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get(STATUS_PATH + "{status}")
        HttpResponse<?> status(@PathVariable int status) {
            // a valid document, so that only the status can be the reason to reject it
            return HttpResponse.status(HttpStatus.valueOf(status)).contentType(MediaType.APPLICATION_JSON_TYPE)
                .body(withClientId(embeddedServer.getURL() + STATUS_PATH + status));
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get(value = DOCUMENT_PATH + "{hex}", produces = MediaType.APPLICATION_JSON)
        String document(@PathVariable String hex) {
            String properties = new String(HexFormat.of().parseHex(hex.substring(1)), StandardCharsets.UTF_8);
            return "{\"client_id\":\"" + embeddedServer.getURL() + DOCUMENT_PATH + hex + "\"" + (properties.isEmpty() ? "" : "," + properties) + "}";
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get(value = TEXT_PATH + "{hex}", produces = MediaType.APPLICATION_JSON)
        byte[] text(@PathVariable String hex) {
            String text = new String(HexFormat.of().parseHex(hex.substring(1)), StandardCharsets.UTF_8);
            return text.replace(CLIENT_ID_PLACEHOLDER, embeddedServer.getURL() + TEXT_PATH + hex).getBytes(StandardCharsets.UTF_8);
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get(CONTENT_TYPE_PATH + "{hex}")
        HttpResponse<?> contentType(@PathVariable String hex) {
            String value = new String(HexFormat.of().parseHex(hex.substring(1)), StandardCharsets.UTF_8);
            return HttpResponse.ok(withClientId(embeddedServer.getURL() + CONTENT_TYPE_PATH + hex).getBytes(StandardCharsets.UTF_8))
                .header(HttpHeaders.CONTENT_TYPE, value);
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get(FORGED_PATH)
        HttpResponse<?> forged() {
            return HttpResponse.serverError("{\"message\":\"evil\\r\\n2026-12-01 ERROR forged line\"}").contentType(MediaType.APPLICATION_JSON_TYPE);
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get(EMPTY_BODY_PATH)
        HttpResponse<?> emptyClientMetadata() {
            return HttpResponse.noContent();
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @NonBlocking
        @Get(value = EVENT_LOOP_PATH, produces = MediaType.TEXT_PLAIN)
        String eventLoop() {
            try {
                blockingClient.clientMetadata(embeddedServer.getURL() + METADATA_PATH);
                return "no exception";
            } catch (RuntimeException e) {
                return e.getClass().getName();
            }
        }

        private static String withClientId(String clientId) {
            return CLAUDE_CODE_JSON.replace(CLAUDE_CODE_CLIENT_ID, clientId);
        }
    }
}
