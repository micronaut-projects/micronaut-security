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

import java.util.List;
import java.util.Objects;

/**
 * Client metadata and the cache directives from the same successful fetch.
 * The caller decides whether and for how long to cache the metadata.
 *
 * @param metadata The client metadata
 * @param cacheControl The unparsed {@code Cache-Control} field values in response order, or an empty list when
 *                     unavailable. Each value may contain multiple directives.
 * @see <a href="https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-6.2">Metadata Caching</a>
 * @since 5.6.0
 */
@Experimental
public record ClientMetadataResponse(ClientMetadata metadata, List<String> cacheControl) {

    /**
     * Creates a response with an immutable copy of the cache directives.
     *
     * @param metadata The client metadata
     * @param cacheControl The {@code Cache-Control} field values
     * @since 5.6.0
     */
    public ClientMetadataResponse {
        Objects.requireNonNull(metadata, "metadata");
        cacheControl = List.copyOf(cacheControl);
    }
}
