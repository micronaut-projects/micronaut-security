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

import io.micronaut.core.annotation.Internal;
import io.micronaut.http.HttpRequest;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;

import java.net.URI;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The requests for client metadata documents in flight, with the validated URL of each. A request is known by its
 * instance: nothing in it says what it is for, so a client filter can neither remove that nor copy it to another request.
 *
 * @since 5.6.0
 */
@Internal
@Singleton
final class ClientMetadataRequests {

    private static final String HTTPS = "https";
    private static final int HTTPS_PORT = 443;
    private static final int HTTP_PORT = 80;

    /**
     * The requests of Micronaut do not override equals, so that the keys are compared by identity.
     */
    private final Map<HttpRequest<?>, URI> urls = new ConcurrentHashMap<>();

    /**
     * @param request A request which is about to be sent, with the validated URL
     */
    void add(HttpRequest<?> request) {
        urls.put(request, request.getUri());
    }

    /**
     * @param request A request which completed, failed or was cancelled
     */
    void remove(HttpRequest<?> request) {
        urls.remove(request);
    }

    /**
     * @param request A request of any HTTP client
     * @return The validated URL if it is a request for a client metadata document, otherwise {@code null}
     */
    @Nullable URI url(HttpRequest<?> request) {
        return urls.get(request);
    }

    /**
     * @param host The host of a connection
     * @param port The port of a connection
     * @return Whether a request in flight is for a document of that host and port
     */
    boolean isExpected(String host, int port) {
        return urls.values().stream().anyMatch(url -> isOn(url, host, port));
    }

    /**
     * @param secure Whether the connection uses TLS
     * @param host The host of the connection
     * @param port The port of the connection
     * @param target The request target
     * @return The validated URL of a request in flight for that target on that connection, otherwise {@code null}
     */
    @Nullable URI find(boolean secure, String host, int port, String target) {
        return urls.values().stream()
            .filter(url -> isSecure(url) == secure && isOn(url, host, port) && target.equals(url.getRawPath()))
            .findFirst()
            .orElse(null);
    }

    /**
     * @param url A validated URL
     * @return The value of the {@code Host} header for it
     */
    static String hostHeader(URI url) {
        return url.getPort() == -1 || url.getPort() == defaultPort(url) ? url.getHost() : url.getHost() + ":" + url.getPort();
    }

    private static boolean isOn(URI url, String host, int port) {
        return host.equals(url.getHost()) && port == (url.getPort() == -1 ? defaultPort(url) : url.getPort());
    }

    private static int defaultPort(URI url) {
        return isSecure(url) ? HTTPS_PORT : HTTP_PORT;
    }

    private static boolean isSecure(URI url) {
        return HTTPS.equalsIgnoreCase(url.getScheme());
    }
}
