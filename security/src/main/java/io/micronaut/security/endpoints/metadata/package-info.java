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
/**
 * OAuth 2.0 Authorization Server Metadata endpoint.
 * The endpoint is disabled by default.
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc8414">RFC 8414 OAuth 2.0 Authorization Server Metadata</a>
 * @since 5.6.0
 */
@Requires(property = AuthorizationServerMetadataConfiguration.PROPERTY_ENABLED, value = StringUtils.TRUE, defaultValue = StringUtils.FALSE)
@Configuration
package io.micronaut.security.endpoints.metadata;

import io.micronaut.context.annotation.Configuration;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.util.StringUtils;
