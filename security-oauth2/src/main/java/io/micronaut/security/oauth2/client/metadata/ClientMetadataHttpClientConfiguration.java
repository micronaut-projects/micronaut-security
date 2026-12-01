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
import io.micronaut.security.oauth2.configuration.OauthConfigurationProperties;

/**
 * Configuration of the default {@link ReactiveClientMetadataHttpClient}. Each setting relaxes one of the protections
 * against server-side request forgery, and is meant for tests and local development only.
 *
 * @since 5.6.0
 */
@Experimental
public interface ClientMetadataHttpClientConfiguration {

    /**
     * The configuration prefix.
     */
    String PREFIX = OauthConfigurationProperties.PREFIX + ".client-metadata";

    /**
     * @return Whether client identifiers with the {@code http} scheme are fetched, in addition to {@code https}.
     */
    boolean isAllowHttp();

    /**
     * @return Whether client identifiers with a port other than the default port of their scheme are fetched.
     */
    boolean isAllowCustomPorts();

    /**
     * @return Whether hosts with a loopback address are fetched. Every other forbidden address stays forbidden.
     */
    boolean isAllowLoopback();
}
