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
import io.micronaut.security.utils.NoRedirectHttpClientConfiguration;
import jakarta.annotation.PreDestroy;
import jakarta.inject.Singleton;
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
        if (!isClientMetadataDocumentUrl(clientId)) {
            return Mono.error(new IllegalArgumentException("The client identifier is not a valid client metadata document URL"));
        }
        return Mono.from(httpClient.retrieve(HttpRequest.GET(clientId), ClientMetadata.class))
            .flatMap(metadata -> clientId.equals(metadata.clientId())
                ? Mono.just(metadata)
                : Mono.error(new IllegalStateException("The client_id of the client metadata document is not equal to the URL it was fetched from")));
    }

    /**
     * Closes the HTTP client this bean created.
     */
    @PreDestroy
    void close() {
        httpClient.close();
    }

    /**
     * @param clientId The client identifier
     * @return Whether the client identifier is an absolute HTTP or HTTPS URL with a host and a path, without user
     * information, fragment or dot path segments.
     */
    private static boolean isClientMetadataDocumentUrl(String clientId) {
        if (StringUtils.isEmpty(clientId)) {
            return false;
        }
        try {
            URI uri = new URI(clientId);
            return isHttpScheme(uri.getScheme())
                && StringUtils.hasText(uri.getHost())
                && uri.getRawUserInfo() == null
                && uri.getRawFragment() == null
                && hasPathWithoutDotSegments(uri.getPath());
        } catch (URISyntaxException e) {
            return false;
        }
    }

    private static boolean isHttpScheme(String scheme) {
        return "https".equalsIgnoreCase(scheme) || "http".equalsIgnoreCase(scheme);
    }

    private static boolean hasPathWithoutDotSegments(String path) {
        if (StringUtils.isEmpty(path) || path.equals("/")) {
            return false;
        }
        for (String segment : path.split("/", -1)) {
            if (segment.equals(".") || segment.equals("..")) {
                return false;
            }
        }
        return true;
    }
}
