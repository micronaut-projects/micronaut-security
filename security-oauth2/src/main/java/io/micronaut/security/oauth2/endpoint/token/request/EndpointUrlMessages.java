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
package io.micronaut.security.oauth2.endpoint.token.request;

import io.micronaut.core.annotation.Internal;
import io.micronaut.security.oauth2.configuration.OauthClientConfiguration;
import io.micronaut.security.oauth2.configuration.OauthClientConfigurationProperties;
import io.micronaut.security.oauth2.configuration.OauthConfigurationProperties;
import io.micronaut.security.utils.EndpointUrlUtils;
import org.jspecify.annotations.NonNull;

/**
 * Messages which name the OAuth 2.0 client, the setting and the value of an endpoint url which is not an absolute
 * {@code http} or {@code https} url. Values are rendered with {@link EndpointUrlUtils#sanitize(String)}.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Internal
final class EndpointUrlMessages {

    /**
     * Describes the token endpoint url found in the OpenID provider metadata.
     */
    static final String METADATA_TOKEN_ENDPOINT = "the token_endpoint of the OpenID provider metadata";

    /**
     * The token endpoint url setting of a client.
     */
    static final String TOKEN_URL = "token.url";

    /**
     * The OpenID token endpoint url setting of a client.
     */
    static final String OPENID_TOKEN_URL = "openid.token.url";

    /**
     * The authorization endpoint url setting of a client.
     */
    static final String AUTHORIZATION_URL = "authorization.url";

    /**
     * The OpenID authorization endpoint url setting of a client.
     */
    static final String OPENID_AUTHORIZATION_URL = "openid.authorization.url";

    private static final String SET_A_URL = "Set a URL which starts with https:// (or http://)";

    private EndpointUrlMessages() {
    }

    /**
     * Describes a setting of a client. For a client bound from configuration, it is the property name, for example
     * {@code micronaut.security.oauth2.clients.<name>.token.url}. Otherwise, for example for a client created with
     * {@code OauthClientConfigurationBuilder}, there is no property to name.
     *
     * @param clientConfiguration The client configuration
     * @param setting The setting relative to the client, for example {@code token.url} or {@code openid.token.url}
     * @return A description of the setting
     */
    @NonNull
    static String setting(@NonNull OauthClientConfiguration clientConfiguration, @NonNull String setting) {
        if (clientConfiguration instanceof OauthClientConfigurationProperties) {
            return OauthConfigurationProperties.PREFIX + ".clients." + clientConfiguration.getName() + "." + setting;
        }
        return "the " + setting + " setting of the client configuration";
    }

    /**
     * @param value The token endpoint url, which has no scheme
     * @param clientName The OAuth 2.0 client name
     * @param source Where the url comes from
     * @return The message of a token request which failed because the url has no scheme and there is no service to resolve it against
     */
    @NonNull
    static String relativeTokenUrl(@NonNull String value, @NonNull String clientName, @NonNull String source) {
        String shown = EndpointUrlUtils.sanitize(value);
        StringBuilder sb = new StringBuilder("Invalid token endpoint URL [").append(shown)
            .append("] for OAuth 2.0 client [").append(clientName).append("] (").append(source)
            .append("): the URL has no scheme, so the request cannot be sent to any host. Set an absolute URL which starts with https:// (or http://)");
        appendExample(sb, value, shown);
        return sb.append(". A URL without a scheme is only valid as a path relative to ")
            .append(servicesUrl(clientName))
            .append(", which is not configured.")
            .toString();
    }

    /**
     * @param value The token endpoint url, which has a scheme but is not an absolute http or https url with a host
     * @param clientName The OAuth 2.0 client name
     * @param source Where the url comes from
     * @return The message of a token request which failed because the url is not an absolute http or https url with a host
     */
    @NonNull
    static String invalidTokenUrl(@NonNull String value, @NonNull String clientName, @NonNull String source) {
        String shown = EndpointUrlUtils.sanitize(value);
        StringBuilder sb = new StringBuilder("Invalid token endpoint URL [").append(shown)
            .append("] for OAuth 2.0 client [").append(clientName).append("] (").append(source)
            .append("): it is not an absolute http or https URL with a host. ").append(SET_A_URL);
        appendExample(sb, value, shown);
        return sb.append('.').toString();
    }

    /**
     * @param value The configured token endpoint url
     * @param clientName The OAuth 2.0 client name
     * @param setting The setting which holds the url
     * @return The startup warning for a token endpoint url which is not an absolute http or https url
     */
    @NonNull
    static String tokenUrlWarning(@NonNull String value, @NonNull String clientName, @NonNull String setting) {
        return "OAuth 2.0 client [" + clientName + "]: " + setting + " is set to [" + EndpointUrlUtils.sanitize(value)
            + "], which is not an absolute http or https URL. Token requests will fail. " + SET_A_URL
            + ", or configure " + servicesUrl(clientName) + " if the value is meant as a relative path.";
    }

    /**
     * @param value The configured authorization endpoint url
     * @param clientName The OAuth 2.0 client name
     * @param setting The setting which holds the url
     * @return The startup warning for an authorization endpoint url which is not an absolute http or https url
     */
    @NonNull
    static String authorizationUrlWarning(@NonNull String value, @NonNull String clientName, @NonNull String setting) {
        return "OAuth 2.0 client [" + clientName + "]: " + setting + " is set to [" + EndpointUrlUtils.sanitize(value)
            + "], which is not an absolute http or https URL. The browser would resolve the login redirect against this application instead of the provider. "
            + SET_A_URL + ".";
    }

    @NonNull
    private static String servicesUrl(@NonNull String clientName) {
        return "micronaut.http.services." + clientName + ".url";
    }

    private static void appendExample(@NonNull StringBuilder sb, @NonNull String value, @NonNull String shown) {
        if (EndpointUrlUtils.canPrefixWithHttps(value)) {
            sb.append(", for example [https://").append(shown).append(']');
        }
    }
}
