/*
 * Copyright 2017-2026 original authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.context.BeanContext;
import io.micronaut.context.annotation.Requires;
import io.micronaut.context.exceptions.ConfigurationException;
import io.micronaut.core.annotation.Internal;
import io.micronaut.core.async.annotation.SingleResult;
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.HttpVersion;
import io.micronaut.http.MediaType;
import io.micronaut.http.MutableHttpRequest;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.HttpClientConfiguration;
import io.micronaut.http.client.HttpVersionSelection;
import io.micronaut.http.client.LoadBalancer;
import io.micronaut.http.client.exceptions.ContentLengthExceededException;
import io.micronaut.http.client.exceptions.HttpClientException;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.http.client.netty.DefaultHttpClient;
import io.micronaut.json.JsonMapper;
import io.micronaut.json.tree.JsonNode;
import io.micronaut.security.oauth2.client.metadata.InvalidClientMetadataException.Reason;
import io.micronaut.security.utils.NoRedirectHttpClientConfiguration;
import jakarta.annotation.PreDestroy;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;
import org.reactivestreams.Publisher;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import reactor.core.publisher.Mono;

import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.TimeoutException;

/**
 * Default implementation of {@link ReactiveClientMetadataHttpClient}, which sends a GET request to the client identifier URL.
 * It uses an {@link HttpClient} of its own, created from a copy of the default {@link HttpClientConfiguration}, which
 * never follows redirects. {@link RecyclingHttpClient} replaces it after a number of hosts. It is closed when the bean is
 * destroyed.
 *
 * <p>The client connects only to addresses vetted by {@link ClientMetadataAddressResolverGroup}, and sends only the request
 * {@link ClientMetadataConnectionGuard} lets through after the client filters ran. Only the Netty HTTP client
 * uses them, and only for direct TCP connections. The bean fails to be created with another HTTP client, or with a proxy,
 * which would resolve the host itself. HTTP/3, which does not use the resolver, is switched off.</p>
 *
 * <p>This relies on how the Netty HTTP client of Micronaut Core connects, which no API of Micronaut Core promises. It was
 * verified with Micronaut Core 5.2.26, and the tests run with the version this project is built with.</p>
 *
 * <p>It does not use the TLS settings of the default configuration: it verifies certificates with the trusted
 * certificates of the JDK, and presents no client certificate (see {@link ClientMetadataSsl}).</p>
 *
 * <p>The client identifier, and so the host, usually comes from an unauthenticated request, while a client metadata
 * document is a few kilobytes. The copy caps the settings below, keeping a stricter value of the default configuration:</p>
 * <ul>
 *     <li>maximum content length: {@value #MAX_CONTENT_LENGTH} bytes</li>
 *     <li>connect timeout: {@link #CONNECT_TIMEOUT}</li>
 *     <li>read timeout: {@link #READ_TIMEOUT}</li>
 *     <li>request timeout, including a body sent slowly: {@link #REQUEST_TIMEOUT}</li>
 *     <li>connection pool idle timeout: {@link #CONNECTION_POOL_IDLE_TIMEOUT}</li>
 * </ul>
 *
 * @since 5.6.0
 */
@Singleton
@Internal
@Requires(classes = {HttpClient.class, DefaultHttpClient.class})
@Requires(beans = {HttpClientConfiguration.class, JsonMapper.class})
final class DefaultReactiveClientMetadataHttpClient implements ReactiveClientMetadataHttpClient {

    /**
     * Maximum content length of a client metadata document, in bytes.
     */
    static final int MAX_CONTENT_LENGTH = 64 * 1024;

    /**
     * Maximum connect timeout.
     */
    static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(3);

    /**
     * Maximum read timeout.
     */
    static final Duration READ_TIMEOUT = Duration.ofSeconds(3);

    /**
     * Maximum request timeout.
     */
    static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(5);

    /**
     * Maximum connection pool idle timeout.
     */
    static final Duration CONNECTION_POOL_IDLE_TIMEOUT = Duration.ofSeconds(5);

    private static final Logger LOG = LoggerFactory.getLogger(DefaultReactiveClientMetadataHttpClient.class);
    private static final int REDIRECTION_MIN = 300;
    private static final int REDIRECTION_MAX = 399;
    private static final String CLIENT_ID = "client_id";

    private final RecyclingHttpClient httpClient;
    private final ClientMetadataRequests requests;
    private final JsonMapper jsonMapper;
    private final ClientMetadataHttpClientConfiguration configuration;
    private final Duration deadline;

    /**
     * @param beanContext The bean context used to create the HTTP client.
     * @param defaultClientConfiguration The default client configuration. Its settings are copied and capped, and the
     *                                   client created from it never follows redirects. It is not modified.
     * @param configuration The client metadata configuration.
     * @param jsonMapper Reads the document.
     * @param ssl The TLS settings, which replace those of the default client configuration.
     * @param guard Guards the connections of the HTTP client.
     */
    DefaultReactiveClientMetadataHttpClient(BeanContext beanContext,
                                            HttpClientConfiguration defaultClientConfiguration,
                                            ClientMetadataHttpClientConfiguration configuration,
                                            JsonMapper jsonMapper,
                                            ClientMetadataSsl ssl,
                                            ClientMetadataConnectionGuard guard) {
        HttpClientConfiguration clientConfiguration = clientConfiguration(defaultClientConfiguration);
        clientConfiguration.setSslConfiguration(ssl.sslConfiguration());
        this.httpClient = new RecyclingHttpClient(() -> createGuardedClient(beanContext, clientConfiguration));
        this.deadline = Objects.requireNonNull(clientConfiguration.getRequestTimeout());
        this.configuration = configuration;
        this.jsonMapper = jsonMapper;
        this.requests = guard.requests();
        warnAboutInsecureSettings(configuration);
    }

    private static void warnAboutInsecureSettings(ClientMetadataHttpClientConfiguration configuration) {
        if (configuration.isAllowHttp() || configuration.isAllowCustomPorts() || configuration.isAllowLoopback()) {
            LOG.warn("Protections of the client metadata requests against server-side request forgery are switched off: allow-http={}, allow-custom-ports={}, allow-loopback={}",
                configuration.isAllowHttp(), configuration.isAllowCustomPorts(), configuration.isAllowLoopback());
        }
    }

    /**
     * Checks the configuration first, so that a connection the guard cannot check is never made: an HTTP/3 connection does
     * not even use the resolver of the configuration.
     *
     * @param beanContext The bean context
     * @param clientConfiguration The configuration of the client
     * @return The client
     */
    static HttpClient createGuardedClient(BeanContext beanContext, HttpClientConfiguration clientConfiguration) {
        if (clientConfiguration.getProxyAddress().isPresent() || clientConfiguration.getProxySelector().isPresent()) {
            throw new ConfigurationException("Client metadata documents cannot be fetched through an HTTP proxy, which would resolve the host of the client identifier itself");
        }
        if (!usesOnlyHttp1(clientConfiguration)) {
            throw new ConfigurationException("Client metadata documents can only be fetched with HTTP/1.1");
        }
        HttpClient client = beanContext.createBean(HttpClient.class, LoadBalancer.empty(), clientConfiguration);
        if (client instanceof DefaultHttpClient nettyClient && nettyClient.getConfiguration() == clientConfiguration) {
            return client;
        }
        client.close();
        throw new ConfigurationException("Client metadata documents can only be fetched with the Netty HTTP client (micronaut-http-client)");
    }

    /**
     * @param defaultClientConfiguration The default client configuration
     * @return A copy with capped limits, redirects disabled and a fresh connection for each request
     */
    static HttpClientConfiguration clientConfiguration(HttpClientConfiguration defaultClientConfiguration) {
        // The guard identifies a request by its channel. A channel must belong to just one exchange.
        HttpClientConfiguration configuration = new NoRedirectHttpClientConfiguration(new UnpooledHttpClientConfiguration(defaultClientConfiguration));
        int maxContentLength = configuration.getMaxContentLength();
        configuration.setMaxContentLength(maxContentLength > 0 && maxContentLength < MAX_CONTENT_LENGTH ? maxContentLength : MAX_CONTENT_LENGTH);
        configuration.setConnectTimeout(atMost(configuration.getConnectTimeout().orElse(null), CONNECT_TIMEOUT));
        configuration.setReadTimeout(atMost(configuration.getReadTimeout().orElse(null), READ_TIMEOUT));
        configuration.setRequestTimeout(atMost(configuration.getRequestTimeout(), REQUEST_TIMEOUT));
        configuration.setConnectionPoolIdleTimeout(atMost(configuration.getConnectionPoolIdleTimeout().orElse(null), CONNECTION_POOL_IDLE_TIMEOUT));
        configuration.setAddressResolverGroupName(UnguardedAddressResolverGroup.NAME);
        // HTTP/1.1 only: ClientMetadataConnectionGuard checks HTTP/1.1 requests, and HTTP/3 does not use the resolver group.
        // The deprecated HTTP version, which the default configuration may set, takes precedence over the other two
        setHttpVersion(configuration);
        configuration.setPlaintextMode(HttpVersionSelection.PlaintextMode.HTTP_1);
        configuration.setAlpnModes(List.of(HttpVersionSelection.ALPN_HTTP_1));
        // a compressed document could exceed the maximum content length once decompressed
        configuration.setDecompressionEnabled(false);
        configuration.setExceptionOnErrorStatus(true);
        return configuration;
    }

    @SuppressWarnings("deprecation")
    private static void setHttpVersion(HttpClientConfiguration configuration) {
        configuration.setHttpVersion(HttpVersion.HTTP_1_1);
    }

    /**
     * @param configuration A client configuration
     * @return Whether a client with that configuration uses only HTTP/1.1, also over TLS and without TLS
     */
    @SuppressWarnings("deprecation")
    static boolean usesOnlyHttp1(HttpClientConfiguration configuration) {
        HttpVersion version = configuration.getHttpVersion();
        if (version != null) {
            return version == HttpVersion.HTTP_1_1 || version == HttpVersion.HTTP_1_0;
        }
        return configuration.getPlaintextMode() == HttpVersionSelection.PlaintextMode.HTTP_1
            && List.of(HttpVersionSelection.ALPN_HTTP_1).equals(configuration.getAlpnModes());
    }

    /**
     * @param configured The configured duration. A missing, zero or negative duration, which may disable the timeout, is not kept.
     * @param cap The maximum duration
     * @return The configured duration if it is positive and shorter than the cap, the cap otherwise
     */
    private static Duration atMost(@Nullable Duration configured, Duration cap) {
        return configured != null && configured.isPositive() && configured.compareTo(cap) < 0 ? configured : cap;
    }

    @Override
    @SingleResult
    public Publisher<ClientMetadata> clientMetadata(String clientId) {
        return clientMetadataResponse(clientId).map(ClientMetadataResponse::metadata);
    }

    @Override
    @SingleResult
    public Mono<ClientMetadataResponse> clientMetadataResponse(String clientId) {
        String invalidUrlMessage = ClientIdUrl.validate(clientId, configuration);
        if (invalidUrlMessage != null) {
            return Mono.error(new InvalidClientMetadataException(Reason.INVALID_CLIENT_ID_URL, invalidUrlMessage));
        }
        return Mono.defer(() -> exchange(HttpRequest.GET(clientId).accept(MediaType.APPLICATION_JSON_TYPE)))
            .switchIfEmpty(Mono.error(() -> unreachable(null)))
            .timeout(deadline)
            .onErrorMap(DefaultReactiveClientMetadataHttpClient::mapError)
            .map(response -> {
                HttpHeaders headers = response.getHeaders();
                return new ClientMetadataResponse(readMetadata(clientId, response), headers.getAll(HttpHeaders.CACHE_CONTROL),
                    headers.get(HttpHeaders.AGE), headers.get(HttpHeaders.DATE));
            });
    }

    /**
     * Closes the HTTP clients this bean created.
     */
    @PreDestroy
    void close() {
        httpClient.close();
    }

    private Mono<HttpResponse<byte[]>> exchange(MutableHttpRequest<?> request) {
        requests.add(request);
        return httpClient.exchange(request).doFinally(signal -> requests.remove(request));
    }

    /**
     * The document is checked before it is read as {@link ClientMetadata}, which drops the properties it does not model.
     */
    private ClientMetadata readMetadata(String clientId, HttpResponse<byte[]> response) {
        byte[] body = readBody(response);
        JsonNode document = readDocument(body);
        validate(clientId, document);
        return validate(clientId, document, readMetadata(body));
    }

    /**
     * The client identifier is checked first: only its own document says something about the client.
     */
    private static void validate(String clientId, JsonNode document) {
        validateClientId(clientId, string(document.get(CLIENT_ID)));
        if (SharedSecrets.isPresent(document)) {
            throw sharedSecret();
        }
        if (KeyMaterial.hasPrivateKey(document)) {
            throw privateKey();
        }
    }

    /**
     * The checks of the document again, on the values it was read as.
     */
    private static ClientMetadata validate(String clientId, JsonNode document, ClientMetadata metadata) {
        validateClientId(clientId, metadata.clientId());
        if (SharedSecrets.isPresent(metadata)) {
            throw sharedSecret();
        }
        if (KeyMaterial.hasPrivateKey(metadata)) {
            throw privateKey();
        }
        if (KeyMaterial.hasBothKeySources(document, metadata)) {
            throw new InvalidClientMetadataException(Reason.CONFLICTING_KEY_SOURCES,
                "The client metadata document must not have both jwks and jwks_uri");
        }
        if (!isConsistent(metadata.tokenEndpointAuthMethod(), metadata.tokenEndpointAuthMethodsSupported())) {
            throw new InvalidClientMetadataException(Reason.INCONSISTENT_AUTH_METHODS,
                "The token_endpoint_auth_method of the client metadata document must be one of its token_endpoint_auth_methods_supported");
        }
        String signingAlg = metadata.tokenEndpointAuthSigningAlg();
        List<@Nullable String> supported = metadata.tokenEndpointAuthSigningAlgValuesSupported();
        if (isNone(signingAlg) || supported != null && supported.stream().anyMatch(DefaultReactiveClientMetadataHttpClient::isNone)) {
            throw new InvalidClientMetadataException(Reason.NONE_SIGNING_ALG,
                "The client metadata document must not specify none as a client authentication signing algorithm");
        }
        if (!isConsistent(signingAlg, supported)) {
            throw new InvalidClientMetadataException(Reason.INCONSISTENT_SIGNING_ALGS,
                "The token_endpoint_auth_signing_alg must be one of the token_endpoint_auth_signing_alg_values_supported");
        }
        return metadata;
    }

    private static void validateClientId(String clientId, @Nullable String documentClientId) {
        if (documentClientId == null) {
            throw new InvalidClientMetadataException(Reason.MISSING_CLIENT_ID,
                "The client metadata document has no client_id; it must be equal to the URL the document is published at");
        }
        if (!clientId.equals(documentClientId)) {
            throw new InvalidClientMetadataException(Reason.CLIENT_ID_MISMATCH,
                "The client_id of the client metadata document is not exactly equal to the URL it was fetched from (simple string comparison)",
                documentClientId, null);
        }
    }

    private static InvalidClientMetadataException sharedSecret() {
        return new InvalidClientMetadataException(Reason.SHARED_SECRET,
            "The client metadata document must not contain a shared secret, a symmetric key, or an authentication method based on a shared secret");
    }

    private static InvalidClientMetadataException privateKey() {
        return new InvalidClientMetadataException(Reason.PRIVATE_KEY, "The client metadata document must not contain private key material");
    }

    /**
     * @param node A node which {@link ClientMetadataTypes} checked to be a string or {@code null}, or no node
     * @return The string, or {@code null}
     */
    private static @Nullable String string(@Nullable JsonNode node) {
        return node != null && node.isString() ? node.getStringValue() : null;
    }

    /**
     * OpenID Connect RP Metadata Choices, Section 2, requires a selected value to appear in the advertised list.
     */
    private static boolean isConsistent(@Nullable String selected, @Nullable List<@Nullable String> supported) {
        return selected == null || supported == null || supported.contains(selected);
    }

    /**
     * Compared ignoring case, as no JWS algorithm is named {@code none} in another case.
     */
    private static boolean isNone(@Nullable String signingAlg) {
        return "none".equalsIgnoreCase(signingAlg);
    }

    private static Throwable mapError(Throwable e) {
        if (e instanceof HttpClientResponseException responseException) {
            // not the cause: its message and body are chosen by the host
            return unexpectedStatus(responseException.code());
        }
        if (e instanceof ContentLengthExceededException) {
            return new InvalidClientMetadataException(Reason.TOO_LARGE, "The client metadata document is too large");
        }
        if (e instanceof TimeoutException || e instanceof HttpClientException) {
            return unreachable(e);
        }
        return e;
    }

    private static InvalidClientMetadataException unreachable(@Nullable Throwable cause) {
        return new InvalidClientMetadataException(Reason.UNREACHABLE, "The client metadata document cannot be fetched", null, cause);
    }

    private static InvalidClientMetadataException unexpectedStatus(int status) {
        return new InvalidClientMetadataException(Reason.UNEXPECTED_STATUS,
            "The client identifier URL responded with the status " + status + "; the status must be 200", null, null, status);
    }

    private static byte[] readBody(HttpResponse<byte[]> response) {
        int status = response.code();
        if (status >= REDIRECTION_MIN && status <= REDIRECTION_MAX) {
            throw new InvalidClientMetadataException(Reason.REDIRECT,
                "The client identifier URL responded with a redirect (" + status
                    + "). Redirects are not followed; publish the client metadata document at the client identifier URL itself",
                null, null, status);
        }
        if (status != HttpStatus.OK.getCode()) {
            throw unexpectedStatus(status);
        }
        if (!isJson(response)) {
            throw new InvalidClientMetadataException(Reason.UNSUPPORTED_CONTENT_TYPE,
                "The content type of the client metadata document must be application/json or application/*+json");
        }
        byte @Nullable [] body = response.body();
        if (body == null) {
            throw new InvalidClientMetadataException(Reason.NO_DOCUMENT, "The client identifier URL returned no client metadata document");
        }
        return body;
    }

    /**
     * The document and the metadata read the same object, as it is valid JSON and nothing but whitespace follows it.
     */
    private JsonNode readDocument(byte[] body) {
        if (StrictJsonObject.isValid(body)) {
            try {
                JsonNode document = jsonMapper.readValue(body, JsonNode.class);
                if (document != null && ClientMetadataTypes.areValid(document)) {
                    return document;
                }
            } catch (IOException | RuntimeException _) {
                // not the cause: its message can contain text of the document, such as a secret
            }
        }
        throw unreadable();
    }

    private ClientMetadata readMetadata(byte[] body) {
        try {
            // not from the tree, which could narrow the numbers of the JWK Set
            ClientMetadata metadata = jsonMapper.readValue(body, ClientMetadata.class);
            if (metadata != null) {
                return metadata;
            }
        } catch (IOException | RuntimeException _) {
            // not the cause: its message can contain text of the document, such as a secret
        }
        throw unreadable();
    }

    private static InvalidClientMetadataException unreadable() {
        return new InvalidClientMetadataException(Reason.UNREADABLE_DOCUMENT, "The client metadata document is not a valid JSON document");
    }

    private static boolean isJson(HttpResponse<?> response) {
        List<String> headers = response.getHeaders().getAll(HttpHeaders.CONTENT_TYPE);
        if (headers.size() != 1) {
            return false;
        }
        return JsonMediaType.isJson(headers.getFirst().strip());
    }
}
