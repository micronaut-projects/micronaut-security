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

import io.micronaut.core.type.Argument;
import io.micronaut.core.util.StringUtils;
import io.micronaut.http.HttpHeaderValues;
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpRequest;
import io.micronaut.security.authentication.UsernamePasswordCredentials;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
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
 * <p>The client secret is sensitive. {@link #toString()} masks it and {@link #equals(Object)} compares it in constant
 * time, but {@link #clientSecret()} returns it in clear: do not log it or write it to a response. To authenticate a
 * client, compare a hash of the client secret with the stored hash with {@link MessageDigest#isEqual(byte[], byte[])}.</p>
 *
 * @param clientId The client identifier. It must not be blank.
 * @param clientSecret The client secret. It must not be blank.
 * @author Sergio del Amo
 * @since 5.6.0
 * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-2.3.1">RFC6749 2.3.1 Client Password</a>
 */
public record ClientPassword(String clientId, String clientSecret) {

    private static final String CLIENT_ID = "client_id";
    private static final String CLIENT_SECRET = "client_secret";
    private static final String BASIC_SCHEME = HttpHeaderValues.AUTHORIZATION_PREFIX_BASIC;

    /**
     * @throws IllegalArgumentException if the client identifier or the client secret is {@code null} or blank
     */
    public ClientPassword {
        if (!StringUtils.hasText(clientId)) {
            throw new IllegalArgumentException("client identifier must not be blank");
        }
        if (!StringUtils.hasText(clientSecret)) {
            throw new IllegalArgumentException("client secret must not be blank");
        }
    }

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
     * Reads the client password from a request, either from an {@code Authorization} header that uses the HTTP Basic
     * authentication scheme or, if the request has no such header, from the request body.
     *
     * <p>As RFC 6749 Section 2.3 forbids a client from using more than one authentication method in a request, a
     * request which uses the HTTP Basic authentication scheme and also sends a {@code client_secret} in its body is
     * rejected. A request whose Basic credentials are invalid is rejected too: the request body is not used as a
     * fallback.</p>
     *
     * @param request HTTP request
     * @return The client password, or {@code null} if the request holds none, its Basic credentials are invalid, or it
     * uses both authentication methods.
     */
    @Nullable
    public static ClientPassword of(HttpRequest<?> request) {
        String authorization = request.getHeaders().get(HttpHeaders.AUTHORIZATION);
        Map<String, Object> body = request.getBody(Argument.mapOf(String.class, Object.class)).orElse(null);
        if (!usesBasicScheme(authorization)) {
            return of(body);
        }
        if (body != null && body.containsKey(CLIENT_SECRET)) {
            return null;
        }
        return of(authorization);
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
        return parseCredentials(authorizationHeaderValue).map(ClientPassword::of).orElse(null);
    }

    /**
     * Reads the client password from the {@code client_id} and {@code client_secret} parameters of a request body.
     *
     * @param body Request body parameters
     * @return The client password, or {@code null} if the body is {@code null}, or either parameter is missing, is not
     * a string, or is blank.
     */
    @Nullable
    public static ClientPassword of(@Nullable Map<String, Object> body) {
        if (body == null) {
            return null;
        }
        if (body.get(CLIENT_ID) instanceof String clientId && body.get(CLIENT_SECRET) instanceof String clientSecret) {
            return ofNullable(clientId, clientSecret);
        }
        return null;
    }

    /**
     * @param credentials Username and password of HTTP Basic authentication
     * @return The client password whose client identifier is the form decoded username and whose client secret is the
     * form decoded password, or {@code null} if either of them is not validly form encoded or is blank.
     */
    @Nullable
    private static ClientPassword of(@NonNull UsernamePasswordCredentials credentials) {
        try {
            return ofNullable(formDecode(credentials.getUsername()), formDecode(credentials.getPassword()));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String formDecode(String value) {
        return URLDecoder.decode(value, StandardCharsets.UTF_8);
    }

    @Nullable
    private static ClientPassword ofNullable(String clientId, String clientSecret) {
        return StringUtils.hasText(clientId) && StringUtils.hasText(clientSecret) ? new ClientPassword(clientId, clientSecret) : null;
    }

    private static boolean usesBasicScheme(@Nullable String authorization) {
        return authorization != null
            && authorization.regionMatches(true, 0, BASIC_SCHEME, 0, BASIC_SCHEME.length())
            && (authorization.length() == BASIC_SCHEME.length() || authorization.charAt(BASIC_SCHEME.length()) == ' ');
    }

    /**
     * @param o The object to compare with
     * @return Whether the object is a client password with the same client identifier and client secret. The client
     * secrets are compared in constant time.
     */
    @Override
    public boolean equals(Object o) {
        return o instanceof ClientPassword other
            && MessageDigest.isEqual(clientSecret.getBytes(StandardCharsets.UTF_8), other.clientSecret.getBytes(StandardCharsets.UTF_8))
            && clientId.equals(other.clientId);
    }

    @Override
    public int hashCode() {
        return clientId.hashCode();
    }

    /**
     * @return A string representation which masks the client secret, so that it is not leaked to logs or exception messages.
     */
    @Override
    public String toString() {
        return "ClientPassword[clientId=" + clientId + ", clientSecret=****]";
    }
}
