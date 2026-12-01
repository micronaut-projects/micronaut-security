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

import io.micronaut.context.exceptions.ConfigurationException;
import io.micronaut.core.annotation.Internal;
import io.micronaut.core.async.annotation.SingleResult;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.client.HttpClient;
import jakarta.inject.Singleton;
import org.reactivestreams.Publisher;

import java.net.MalformedURLException;
import java.net.URL;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

/**
 * Default implementation of {@link ReactiveClientMetadataHttpClient}, which sends a GET request to the client identifier URL.
 * It keeps an {@link HttpClient} per client identifier.
 *
 * @since 5.6.0
 */
@Singleton
@Internal
final class DefaultReactiveClientMetadataHttpClient implements ReactiveClientMetadataHttpClient {

    private ConcurrentMap<String, HttpClient> clients = new ConcurrentHashMap<>();

    @Override
    @SingleResult
    public Publisher<ClientMetadata> clientMetadata(String clientId) {
        return clients.computeIfAbsent(clientId, key -> {
            try {
                return HttpClient.create(new URL(key));
            } catch (MalformedURLException e) {
                throw new ConfigurationException("token URL " + key + " is invalid", e);
            }
        }).retrieve(HttpRequest.GET(clientId), ClientMetadata.class);
    }
}
