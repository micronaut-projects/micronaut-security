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
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;
import reactor.core.publisher.Mono;

import java.net.URI;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Semaphore;
import java.util.function.Supplier;

/**
 * Sends the requests of the IndieAuth flow to user supplied URLs. It follows redirects itself so that every hop is
 * checked by the {@link IndieAuthUrlValidator}, resolves names through {@link IndieAuthAddressResolverGroup}, never
 * uses a proxy, sends no cookies or credentials, bounds the size of the responses, and never retries.
 *
 * <p>Connections are not pooled, so no idle socket stays open to a host an anonymous user chose. The Netty client
 * still keeps an entry for every host it connected to until it is closed, so the client is replaced by a new one after
 * {@value #MAX_HOSTS_PER_CLIENT} distinct hosts, and the old one is closed once its requests complete. At most
 * {@value #MAX_CONCURRENT_REQUESTS} requests are in flight at the same time; more fail at once.</p>
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Singleton
final class IndieAuthHttpClient implements AutoCloseable {

    /**
     * The number of distinct hosts a client connects to before it is replaced.
     */
    static final int MAX_HOSTS_PER_CLIENT = 256;

    /**
     * The number of requests in flight at the same time, beyond which requests fail at once.
     */
    static final int MAX_CONCURRENT_REQUESTS = 64;

    private static final int REDIRECTION_MIN = 300;
    private static final int REDIRECTION_MAX = 399;
    private static final int SUCCESS_MIN = 200;
    private static final int SUCCESS_MAX = 299;

    /**
     * Requests in flight, each of which may hold a response body of up to max-response-size.
     */
    final Semaphore requestPermits = new Semaphore(MAX_CONCURRENT_REQUESTS);

    private final Supplier<HttpClient> clientFactory;
    private final IndieAuthUrlValidator urlValidator;
    private final int maxRedirects;
    private final int maxHostsPerClient;
    private final Set<Generation> open = new HashSet<>();
    private Generation current;

    @Inject
    IndieAuthHttpClient(BeanContext beanContext,
                        IndieAuthConfiguration configuration,
                        IndieAuthUrlValidator urlValidator) {
        this(beanContext, configuration, urlValidator, MAX_HOSTS_PER_CLIENT);
    }

    /**
     * @param beanContext The bean context
     * @param configuration The IndieAuth configuration
     * @param urlValidator The URL validator
     * @param maxHostsPerClient The number of distinct hosts a client connects to before it is replaced
     */
    IndieAuthHttpClient(BeanContext beanContext,
                        IndieAuthConfiguration configuration,
                        IndieAuthUrlValidator urlValidator,
                        int maxHostsPerClient) {
        this.urlValidator = urlValidator;
        this.maxRedirects = Math.max(0, configuration.getMaxRedirects());
        this.maxHostsPerClient = Math.max(1, maxHostsPerClient);
        // a new configuration, not the application's one: no proxy, no default headers
        NoRedirectHttpClientConfiguration clientConfiguration = new NoRedirectHttpClientConfiguration(new DefaultHttpClientConfiguration());
        clientConfiguration.setAddressResolverGroupName(IndieAuthAddressResolverGroup.NAME);
        clientConfiguration.setMaxContentLength(configuration.getMaxResponseSize());
        clientConfiguration.setConnectTimeout(configuration.getConnectTimeout());
        clientConfiguration.setReadTimeout(configuration.getReadTimeout());
        // every connection is closed after its request
        clientConfiguration.getConnectionPoolConfiguration().setEnabled(false);
        this.clientFactory = () -> {
            HttpClient client = beanContext.createBean(HttpClient.class, LoadBalancer.empty(), clientConfiguration);
            if (!(client instanceof DefaultHttpClient)) {
                client.close();
                // only the Netty client resolves names through the resolver group that blocks private addresses
                throw new ConfigurationException("IndieAuth requires the Netty HTTP client (micronaut-http-client)");
            }
            return client;
        };
        this.current = new Generation(clientFactory.get());
        open.add(current);
    }

    /**
     * @return The client that new requests use
     */
    synchronized HttpClient currentClient() {
        return current.client;
    }

    private <T> Mono<HttpResponse<T>> exchange(MutableHttpRequest<?> request, Class<T> bodyType) {
        return Mono.defer(() -> {
            request.setAttribute(IndieAuthCredentialsFilter.ATTRIBUTE, Boolean.TRUE);
            if (!requestPermits.tryAcquire()) {
                return Mono.error(new IndieAuthException("Too many IndieAuth requests are in flight"));
            }
            Generation generation = acquire(request.getUri());
            return Mono.from(generation.client.exchange(request, bodyType))
                .doFinally(signal -> {
                    release(generation);
                    requestPermits.release();
                });
        });
    }

    private synchronized Generation acquire(URI url) {
        String host = url.getScheme() + "://" + url.getHost() + ":" + url.getPort();
        if (!current.hosts.contains(host) && current.hosts.size() >= maxHostsPerClient) {
            current.retired = true;
            closeIfDone(current);
            current = new Generation(clientFactory.get());
            open.add(current);
        }
        current.hosts.add(host);
        current.inFlight++;
        return current;
    }

    private synchronized void release(Generation generation) {
        generation.inFlight--;
        closeIfDone(generation);
    }

    private void closeIfDone(Generation generation) {
        if (generation.retired && generation.inFlight == 0 && open.remove(generation)) {
            generation.client.close();
        }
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
        return exchange(request, byte[].class)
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
        return exchange(request, byte[].class)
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
        } catch (IllegalArgumentException _) {
            throw new IndieAuthException("Invalid Location header");
        }
    }

    @Override
    @PreDestroy
    public synchronized void close() {
        open.forEach(generation -> generation.client.close());
        open.clear();
    }

    /**
     * A client, the hosts it connected to, and its requests in flight. Guarded by the {@link IndieAuthHttpClient}.
     */
    private static final class Generation {
        private final HttpClient client;
        private final Set<String> hosts = new HashSet<>();
        private int inFlight;
        private boolean retired;

        private Generation(HttpClient client) {
            this.client = client;
        }
    }

    /**
     * A response to a GET request. Not a record: it holds the body as an array, which records compare by identity.
     */
    static final class Resource {

        private final URI url;
        private final List<String> links;
        private final @Nullable MediaType contentType;
        private final byte[] body;

        /**
         * @param url The URL of the response, after redirects
         * @param links The values of the {@code Link} headers
         * @param contentType The content type
         * @param body The body
         */
        Resource(URI url, List<String> links, @Nullable MediaType contentType, byte[] body) {
            this.url = url;
            this.links = links;
            this.contentType = contentType;
            this.body = body;
        }

        /**
         * @return The URL of the response, after redirects
         */
        URI url() {
            return url;
        }

        /**
         * @return The values of the {@code Link} headers
         */
        List<String> links() {
            return links;
        }

        /**
         * @return The content type, or {@code null}
         */
        @Nullable MediaType contentType() {
            return contentType;
        }

        /**
         * @return The body
         */
        byte[] body() {
            return body;
        }
    }
}
