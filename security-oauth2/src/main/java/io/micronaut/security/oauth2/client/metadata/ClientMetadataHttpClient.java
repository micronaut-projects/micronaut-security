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

/**
 * Blocking HTTP client that fetches the {@link ClientMetadata} document of an OAuth 2.0 client.
 *
 * @see ReactiveClientMetadataHttpClient
 * @since 5.6.0
 */
@Blocking
public interface ClientMetadataHttpClient {

    /**
     * Fetches the client metadata document published at the client identifier URL.
     *
     * @param clientId The client identifier, which is the URL of the client metadata document.
     * @return The client metadata.
     */
    ClientMetadata clientMetadata(String clientId);
}
