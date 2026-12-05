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

import io.micronaut.context.annotation.ConfigurationProperties;
import io.micronaut.context.annotation.Requires;
import io.micronaut.security.oauth2.endpoint.AbstractCookieConfiguration;

/**
 * Configuration of the cookie that keeps the {@link IndieAuthRequest} between the login and the callback.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Requires(property = IndieAuthConfiguration.PREFIX + ".persistence", value = IndieAuthConfiguration.PERSISTENCE_COOKIE, defaultValue = IndieAuthConfiguration.PERSISTENCE_COOKIE)
@ConfigurationProperties(CookieIndieAuthRequestPersistenceConfiguration.PREFIX)
final class CookieIndieAuthRequestPersistenceConfiguration extends AbstractCookieConfiguration {

    static final String PREFIX = IndieAuthConfiguration.PREFIX + ".cookie";

    private static final String DEFAULT_COOKIE_NAME = "INDIEAUTH_REQUEST";

    /**
     * Cookie Name. Default value INDIEAUTH_REQUEST.
     *
     * @param cookieName Cookie name
     */
    @Override
    public void setCookieName(String cookieName) {
        this.cookieName = cookieName;
    }

    @Override
    public String defaultCookieName() {
        return DEFAULT_COOKIE_NAME;
    }
}
