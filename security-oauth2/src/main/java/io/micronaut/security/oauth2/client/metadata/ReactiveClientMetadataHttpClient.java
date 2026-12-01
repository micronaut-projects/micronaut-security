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

import io.micronaut.core.annotation.Experimental;
import io.micronaut.core.async.annotation.SingleResult;
import org.jspecify.annotations.NonNull;
import org.reactivestreams.Publisher;

/**
 * Reactive HTTP client that fetches the {@link ClientMetadata} document of an OAuth 2.0 client, as described by the
 * OAuth Client ID Metadata Document draft.
 *
 * <p>The default implementation enforces these requirements of the draft:</p>
 * <ul>
 *     <li>The client identifier is an absolute URL with a host and a path, without user information, fragment, or
 *     {@code .} and {@code ..} path segments.</li>
 *     <li>Redirects are not followed.</li>
 *     <li>The {@code client_id} of the document is equal to the client identifier, using simple string comparison.</li>
 * </ul>
 *
 * <p>It also limits the cost of a fetch: a response larger than 64 KiB is rejected, the connect and read timeouts are at
 * most 3 seconds, the request timeout at most 5 seconds, and idle connections are closed after at most 5 seconds. A
 * stricter setting of the default HTTP client configuration is kept.</p>
 *
 * <p>It leaves these to the caller:</p>
 * <ul>
 *     <li>Requiring the {@code https} scheme. Plain {@code http} is accepted.</li>
 *     <li>Protection against server-side request forgery. The client identifier usually comes from an unauthenticated
 *     request, and any host is fetched, including loopback, private and link-local addresses. Validate the client
 *     identifier, for example against a list of allowed hosts, before calling this client.</li>
 *     <li>Rejecting documents whose {@code token_endpoint_auth_method} is based on a shared secret
 *     ({@code client_secret_basic}, {@code client_secret_post} or {@code client_secret_jwt}), or that contain a
 *     {@code client_secret}. {@link ClientMetadata} does not model {@code client_secret}, and unknown properties are
 *     ignored.</li>
 *     <li>Validating the {@code redirect_uris} and the other metadata values.</li>
 *     <li>Isolation from slow name resolution. Host names are resolved by the default resolver of the HTTP client, which
 *     blocks a thread of the default event loop group, shared with the HTTP server, while it waits for the DNS
 *     server of the host.</li>
 *     <li>Caching the document.</li>
 * </ul>
 *
 * @see ClientMetadataHttpClient
 * @see <a href="https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/">OAuth Client ID Metadata Document</a>
 * @since 5.6.0
 */
@Experimental
public interface ReactiveClientMetadataHttpClient {

    /**
     * Fetches the client metadata document published at the client identifier URL.
     *
     * @param clientId The client identifier, which is the URL of the client metadata document. The default
     *                 implementation fetches any {@code http} or {@code https} host, including loopback and internal
     *                 addresses: validate a client identifier that comes from an untrusted request before calling it.
     * @return A publisher that emits the client metadata, whose {@link ClientMetadata#clientId()} is equal to
     * {@code clientId}. It never completes without emitting. It signals an {@link InvalidClientMetadataException}
     * if the client identifier is not a valid client metadata document URL, the URL responds with a redirect, or the
     * document's {@code client_id} is missing or not equal to the client identifier; see
     * {@link InvalidClientMetadataException#getReason()}. It signals an
     * {@link io.micronaut.http.client.exceptions.HttpClientException} if the request fails, the response has an error
     * status, or the response has no body or cannot be read.
     */
    @SingleResult
    @NonNull
    Publisher<ClientMetadata> clientMetadata(@NonNull String clientId);
}
