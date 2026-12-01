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
import io.micronaut.core.annotation.Internal;
import io.micronaut.core.async.annotation.SingleResult;
import io.micronaut.core.util.StringUtils;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.HttpClientConfiguration;
import io.micronaut.http.client.LoadBalancer;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.security.oauth2.client.metadata.InvalidClientMetadataException.Reason;
import io.micronaut.security.utils.NoRedirectHttpClientConfiguration;
import jakarta.annotation.PreDestroy;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;
import org.reactivestreams.Publisher;
import reactor.core.publisher.Mono;

import java.net.URI;
import java.net.URISyntaxException;

/**
 * Default implementation of {@link ReactiveClientMetadataHttpClient}, which sends a GET request to the client identifier URL.
 * It uses a single {@link HttpClient}, created from the default {@link HttpClientConfiguration}, which never follows redirects.
 * The client is closed when the bean is destroyed.
 *
 * @since 5.6.0
 */
@Singleton
@Internal
@Requires(classes = HttpClient.class)
@Requires(beans = HttpClientConfiguration.class)
final class DefaultReactiveClientMetadataHttpClient implements ReactiveClientMetadataHttpClient {

    private final HttpClient httpClient;

    /**
     * @param beanContext The bean context used to create the HTTP client.
     * @param defaultClientConfiguration The default client configuration. Its settings are copied, but the client created
     *                                   from it never follows redirects.
     */
    DefaultReactiveClientMetadataHttpClient(BeanContext beanContext,
                                            HttpClientConfiguration defaultClientConfiguration) {
        this.httpClient = beanContext.createBean(HttpClient.class, LoadBalancer.empty(), new NoRedirectHttpClientConfiguration(defaultClientConfiguration));
    }

    @Override
    @SingleResult
    public Publisher<ClientMetadata> clientMetadata(String clientId) {
        String invalidUrlMessage = validateClientMetadataDocumentUrl(clientId);
        if (invalidUrlMessage != null) {
            return Mono.error(new InvalidClientMetadataException(Reason.INVALID_CLIENT_ID_URL, invalidUrlMessage));
        }
        return Mono.from(httpClient.retrieve(HttpRequest.GET(clientId), ClientMetadata.class))
            .onErrorMap(DefaultReactiveClientMetadataHttpClient::isRedirect, e -> new InvalidClientMetadataException(Reason.REDIRECT,
                "The client identifier URL responded with a redirect (" + ((HttpClientResponseException) e).getStatus().getCode()
                    + "). Redirects are not followed; publish the client metadata document at the client identifier URL itself",
                null, e))
            .flatMap(metadata -> checkClientId(clientId, metadata));
    }

    /**
     * Closes the HTTP client this bean created.
     */
    @PreDestroy
    void close() {
        httpClient.close();
    }

    private static Mono<ClientMetadata> checkClientId(String clientId, ClientMetadata metadata) {
        if (metadata.clientId() == null) {
            return Mono.error(new InvalidClientMetadataException(Reason.MISSING_CLIENT_ID,
                "The client metadata document has no client_id; it must be equal to the URL the document is published at"));
        }
        if (!clientId.equals(metadata.clientId())) {
            return Mono.error(new InvalidClientMetadataException(Reason.CLIENT_ID_MISMATCH,
                "The client_id of the client metadata document is not exactly equal to the URL it was fetched from (simple string comparison)",
                metadata.clientId(), null));
        }
        return Mono.just(metadata);
    }

    private static boolean isRedirect(Throwable e) {
        return e instanceof HttpClientResponseException responseException
            && responseException.getStatus().getCode() >= 300
            && responseException.getStatus().getCode() < 400;
    }

    /**
     * @param clientId The client identifier
     * @return A message saying why the client identifier is not a valid client metadata document URL, or {@code null}
     * if it is an absolute HTTP or HTTPS URL with a host and a path, without user information, fragment or dot path
     * segments.
     */
    static @Nullable String validateClientMetadataDocumentUrl(@Nullable String clientId) {
        if (StringUtils.isEmpty(clientId)) {
            return "The client identifier is empty; it must be the URL of the client metadata document";
        }
        URI uri;
        try {
            uri = new URI(clientId);
        } catch (URISyntaxException e) {
            return "The client identifier is not a valid URL; it must be the URL of the client metadata document";
        }
        if (!isHttpScheme(uri.getScheme())) {
            return "The client identifier must be an absolute http or https URL";
        }
        if (StringUtils.isEmpty(uri.getHost())) {
            return "The client identifier URL has no host";
        }
        if (uri.getRawUserInfo() != null) {
            return "The client identifier URL must not contain user information";
        }
        if (uri.getRawFragment() != null) {
            return "The client identifier URL must not contain a fragment";
        }
        if (StringUtils.isEmpty(uri.getPath()) || uri.getPath().equals("/")) {
            return "The client identifier URL has no path; the client metadata document must be published at a path such as /client-metadata.json";
        }
        if (hasDotSegment(uri.getPath())) {
            return "The client identifier URL must not contain '.' or '..' path segments";
        }
        return null;
    }

    private static boolean isHttpScheme(@Nullable String scheme) {
        return "https".equalsIgnoreCase(scheme) || "http".equalsIgnoreCase(scheme);
    }

    private static boolean hasDotSegment(String path) {
        for (String segment : path.split("/", -1)) {
            if (segment.equals(".") || segment.equals("..")) {
                return true;
            }
        }
        return false;
    }
}
