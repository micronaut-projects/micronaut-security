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

import io.micronaut.core.annotation.Blocking;
import io.micronaut.core.annotation.Experimental;

/**
 * Blocking HTTP client that fetches the {@link ClientMetadata} document of an OAuth 2.0 client, as described by the
 * OAuth Client ID Metadata Document draft.
 *
 * <p>See {@link ReactiveClientMetadataHttpClient} for the requirements the default implementation enforces and the
 * ones it leaves to the caller.</p>
 *
 * <p>It blocks the calling thread: do not call it on a Netty event loop thread, where the default implementation fails
 * with an {@link IllegalStateException}. Use {@link ReactiveClientMetadataHttpClient} there instead.</p>
 *
 * @see ReactiveClientMetadataHttpClient
 * @see <a href="https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/">OAuth Client ID Metadata Document</a>
 * @since 5.6.0
 */
@Experimental
public interface ClientMetadataHttpClient {

    /**
     * Fetches the client metadata document published at the client identifier URL.
     *
     * @param clientId The client identifier, which is the URL of the client metadata document.
     * @return The client metadata. Its {@link ClientMetadata#clientId()} is equal to {@code clientId}.
     * @throws InvalidClientMetadataException If the client identifier is not allowed, the document cannot be fetched or
     * read, or its {@code client_id} is missing or not equal to the client identifier; see
     * {@link InvalidClientMetadataException#getReason()}.
     * @throws io.micronaut.http.client.exceptions.HttpClientException If the response has an error status or is too large.
     */
    @Blocking
    ClientMetadata clientMetadata(String clientId);
}
