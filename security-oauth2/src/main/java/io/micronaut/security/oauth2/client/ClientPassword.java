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
package io.micronaut.security.oauth2.client;

import io.micronaut.core.annotation.Introspected;
import io.micronaut.core.type.Argument;
import io.micronaut.core.util.StringUtils;
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpRequest;
import io.micronaut.security.authentication.UsernamePasswordCredentials;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Map;

import static io.micronaut.security.authentication.BasicAuthUtils.parseCredentials;

/**
 * Client credentials of an OAuth 2.0 client that was issued a client password: a client identifier and a client secret.
 *
 * <p>The client authenticates with the authorization server by sending them in one of two ways:</p>
 * <ul>
 * <li>With the HTTP Basic authentication scheme, in the {@code Authorization} header. The client identifier is the
 * username and the client secret is the password. Authorization servers must support this method.</li>
 * <li>As the {@code client_id} and {@code client_secret} parameters of the request body. RFC 6749 does not recommend
 * this method and limits it to clients which are unable to use HTTP Basic authentication.</li>
 * </ul>
 *
 * @param clientId The client identifier.
 * @param clientSecret The client secret.
 * @author Sergio del Amo
 * @since 5.6.0
 * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-2.3.1">RFC6749 2.3.1 Client Password</a>
 */
@Introspected
public record ClientPassword(String clientId, String clientSecret) {

    private static final String CLIENT_ID = "client_id";
    private static final String CLIENT_SECRET = "client_secret";

    /**
     * Reads the client password from the {@code Authorization} header of a request that uses the HTTP Basic
     * authentication scheme.
     *
     * @param headers HTTP headers
     * @return The client password, or {@code null} if the request has no {@code Authorization} header, the header does
     * not hold valid Basic credentials, or the client identifier or the client secret is blank.
     */
    @Nullable
    public static ClientPassword of(HttpHeaders headers) {
        return of(headers.get(HttpHeaders.AUTHORIZATION));
    }

    /**
     * Reads the client password from a request. The {@code Authorization} header takes precedence; the request body
     * is read only if the header does not hold a client password.
     *
     * @param request HTTP request
     * @return The client password, or {@code null} if neither the {@code Authorization} header nor the request body
     * holds one.
     */
    @Nullable
    public static ClientPassword of(HttpRequest<?> request) {
        ClientPassword clientPassword = of (request.getHeaders());
        if (clientPassword != null) {
            return clientPassword;
        }
        Map<String, Object> body = request.getBody(Argument.mapOf(String.class, Object.class)).orElse(null);
        return of(body);
    }

    /**
     * Reads the client password from the value of an {@code Authorization} header that uses the HTTP Basic
     * authentication scheme.
     *
     * <p>As RFC 6749 Section 2.3.1 requires, the client identifier and the client secret are each decoded with the
     * {@code application/x-www-form-urlencoded} algorithm after they are split at the first colon. Thus, a client
     * identifier may contain a colon, sent as {@code %3A}, and a literal plus sign must be sent as {@code %2B}.</p>
     *
     * @param authorizationHeaderValue Value of the {@code Authorization} header
     * @return The client password, or {@code null} if the value is blank, it does not hold valid Basic credentials,
     * the client identifier or the client secret is not validly form encoded, or either of them is blank.
     */
    @Nullable
    public static ClientPassword of(@Nullable String authorizationHeaderValue) {
        if (!StringUtils.hasText(authorizationHeaderValue)) {
            return null;
        }
        return parseCredentials(authorizationHeaderValue).map(ClientPassword::of)
            .filter(clientPassword -> StringUtils.hasText(clientPassword.clientId) && StringUtils.hasText(clientPassword.clientSecret))
            .orElse(null);
    }

    /**
     * Reads the client password from the {@code client_id} and {@code client_secret} parameters of a request body.
     *
     * @param body Request body parameters
     * @return The client password, or {@code null} if the body is {@code null} or it lacks either parameter.
     */
    @Nullable
    public static ClientPassword of(@Nullable Map<String, Object> body) {
        if (body == null) {
            return null;
        }
        Object clientIdObject = body.get(CLIENT_ID);
        if (clientIdObject == null) {
            return null;
        }
        Object clientSecretObject = body.get(CLIENT_SECRET);
        if (clientSecretObject == null) {
            return null;
        }
        return new ClientPassword(clientIdObject.toString(), clientSecretObject.toString());
    }

    /**
     * @param credentials Username and password of HTTP Basic authentication
     * @return The client password whose client identifier is the form decoded username and whose client secret is the
     * form decoded password, or {@code null} if either of them is not validly form encoded.
     */
    @Nullable
    private static ClientPassword of(@NonNull UsernamePasswordCredentials credentials) {
        try {
            return new ClientPassword(formDecode(credentials.getUsername()), formDecode(credentials.getPassword()));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String formDecode(String value) {
        return URLDecoder.decode(value, StandardCharsets.UTF_8);
    }

    /**
     * @return A string representation which masks the client secret, so that it is not leaked to logs or exception messages.
     */
    @Override
    public String toString() {
        return "ClientPassword[clientId=" + clientId + ", clientSecret=****]";
    }
}
