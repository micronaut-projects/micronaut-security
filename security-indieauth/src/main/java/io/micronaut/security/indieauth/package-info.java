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
 * Lets users sign in with their own website through <a href="https://indieauth.spec.indieweb.org">IndieAuth</a>.
 *
 * <p>The module is an IndieAuth client: it discovers the user's authorization server from their profile URL,
 * redirects to it, and redeems the authorization code at its authorization endpoint. Anyone who owns a website can
 * sign in, so authorization decisions belong in an {@link io.micronaut.security.indieauth.IndieAuthAuthenticationMapper}.</p>
 *
 * <p>The module lives outside the {@code io.micronaut.security.oauth2} package, so it repeats the OAuth 2.0 switch.</p>
 *
 * @since 5.6.0
 */
@Configuration
@NullMarked
@Requires(property = IndieAuthConfiguration.PREFIX + ".enabled", notEquals = StringUtils.FALSE)
@Requires(property = OauthConfigurationProperties.PREFIX + ".enabled", notEquals = StringUtils.FALSE)
package io.micronaut.security.indieauth;

import io.micronaut.context.annotation.Configuration;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.util.StringUtils;
import io.micronaut.security.oauth2.configuration.OauthConfigurationProperties;
import org.jspecify.annotations.NullMarked;
