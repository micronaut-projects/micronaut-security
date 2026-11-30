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
package io.micronaut.security.indieauth;

import io.micronaut.context.BeanContext;
import io.micronaut.context.exceptions.ConfigurationException;
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.MediaType;
import io.micronaut.http.MutableHttpRequest;
import io.micronaut.http.client.DefaultHttpClientConfiguration;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.LoadBalancer;
import io.micronaut.http.client.netty.DefaultHttpClient;
import io.micronaut.security.utils.NoRedirectHttpClientConfiguration;
import jakarta.annotation.PreDestroy;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;
import reactor.core.publisher.Mono;

import java.net.URI;
import java.util.List;
import java.util.Map;

/**
 * Sends the requests of the IndieAuth flow to user supplied URLs. It follows redirects itself so that every hop is
 * checked by the {@link IndieAuthUrlValidator}, resolves names through {@link IndieAuthAddressResolverGroup}, never
 * uses a proxy, sends no cookies or credentials, bounds the size of the responses, and never retries.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Singleton
final class IndieAuthHttpClient implements AutoCloseable {

    private static final int REDIRECTION_MIN = 300;
    private static final int REDIRECTION_MAX = 399;
    private static final int SUCCESS_MIN = 200;
    private static final int SUCCESS_MAX = 299;

    private final HttpClient httpClient;
    private final IndieAuthUrlValidator urlValidator;
    private final int maxRedirects;

    IndieAuthHttpClient(BeanContext beanContext,
                        IndieAuthConfiguration configuration,
                        IndieAuthUrlValidator urlValidator) {
        this.urlValidator = urlValidator;
        this.maxRedirects = Math.max(0, configuration.getMaxRedirects());
        // a new configuration, not the application's one: no proxy, no default headers
        NoRedirectHttpClientConfiguration clientConfiguration = new NoRedirectHttpClientConfiguration(new DefaultHttpClientConfiguration());
        clientConfiguration.setAddressResolverGroupName(IndieAuthAddressResolverGroup.NAME);
        clientConfiguration.setMaxContentLength(configuration.getMaxResponseSize());
        clientConfiguration.setConnectTimeout(configuration.getConnectTimeout());
        clientConfiguration.setReadTimeout(configuration.getReadTimeout());
        HttpClient client = beanContext.createBean(HttpClient.class, LoadBalancer.empty(), clientConfiguration);
        if (!(client instanceof DefaultHttpClient)) {
            client.close();
            // only the Netty client resolves names through the resolver group that blocks private addresses
            throw new ConfigurationException("IndieAuth requires the Netty HTTP client (micronaut-http-client)");
        }
        this.httpClient = client;
    }

    /**
     * Sends a GET request and follows redirects.
     *
     * @param url The URL
     * @param accept The accepted media types
     * @return The response of the last request
     */
    Mono<Resource> get(URI url, String accept) {
        return get(url, accept, 0);
    }

    private Mono<Resource> get(URI url, String accept, int redirects) {
        if (!urlValidator.isAllowed(url)) {
            return Mono.error(new IndieAuthException("A URL is not allowed by the IndieAuthUrlValidator"));
        }
        MutableHttpRequest<?> request = HttpRequest.GET(url).accept(accept);
        return Mono.from(httpClient.exchange(request, byte[].class))
            .flatMap(response -> {
                int status = response.code();
                if (status >= REDIRECTION_MIN && status <= REDIRECTION_MAX) {
                    if (redirects >= maxRedirects) {
                        return Mono.error(new IndieAuthException("Too many redirects"));
                    }
                    return Mono.justOrEmpty(response.getHeaders().get(HttpHeaders.LOCATION))
                        .map(location -> resolve(url, location))
                        .switchIfEmpty(Mono.error(() -> new IndieAuthException("Redirect without a Location header")))
                        .flatMap(next -> get(next, accept, redirects + 1));
                }
                return Mono.just(new Resource(url, response.getHeaders().getAll(HttpHeaders.LINK),
                    response.getContentType().orElse(null), body(response, status)));
            });
    }

    /**
     * Sends a form with a POST request and accepts JSON. Redirects are not followed.
     *
     * @param url The URL
     * @param form The form parameters
     * @return The response body
     */
    Mono<byte[]> postForm(URI url, Map<String, String> form) {
        if (!urlValidator.isAllowed(url)) {
            return Mono.error(new IndieAuthException("A URL is not allowed by the IndieAuthUrlValidator"));
        }
        MutableHttpRequest<Map<String, String>> request = HttpRequest.POST(url, form)
            .contentType(MediaType.APPLICATION_FORM_URLENCODED_TYPE)
            .accept(MediaType.APPLICATION_JSON_TYPE);
        return Mono.from(httpClient.exchange(request, byte[].class))
            .map(response -> body(response, response.code()));
    }

    private static byte[] body(HttpResponse<byte[]> response, int status) {
        if (status < SUCCESS_MIN || status > SUCCESS_MAX) {
            throw new IndieAuthException("Unexpected HTTP status " + status);
        }
        return response.getBody().orElseGet(() -> new byte[0]);
    }

    private static URI resolve(URI base, String location) {
        try {
            return base.resolve(location);
        } catch (IllegalArgumentException e) {
            throw new IndieAuthException("Invalid Location header");
        }
    }

    @Override
    @PreDestroy
    public void close() {
        httpClient.close();
    }

    /**
     * A response to a GET request.
     *
     * @param url The URL of the response, after redirects
     * @param links The values of the {@code Link} headers
     * @param contentType The content type
     * @param body The body
     */
    record Resource(URI url, List<String> links, @Nullable MediaType contentType, byte[] body) {
    }
}
