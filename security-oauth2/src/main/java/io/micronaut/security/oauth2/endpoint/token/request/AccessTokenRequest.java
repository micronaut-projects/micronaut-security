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

import io.micronaut.core.util.StringUtils;
import io.micronaut.serde.annotation.Serdeable;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import tools.jackson.databind.PropertyNamingStrategies;
import tools.jackson.databind.annotation.JsonNaming;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Access token request of the OAuth 2.0 authorization code grant. The client sends these parameters to the token
 * endpoint using the {@code application/x-www-form-urlencoded} format.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 * @see <a href="https://www.rfc-editor.org/info/rfc6749/#section-4.1.3">RFC 6749 4.1.3 Access Token Request</a>
 */
public class AccessTokenRequest implements Map<String, Object> {
    /**
     * The client assertion type for JWT bearer client authentication.
     *
     * @since 5.6.0
     * @see <a href="https://www.rfc-editor.org/info/rfc7523/#section-2.2">RFC 7523 2.2 Using JWTs for Client Authentication</a>
     */
    public static final String CLIENT_ASSERTION_TYPE_JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

    private static final String GRANT_TYPE = "grant_type";
    private static final String CODE = "code";
    private static final String REDIRECT_URI = "redirect_uri";
    private static final String CLIENT_ID = "client_id";
    private static final String CLIENT_SECRET = "client_secret";
    private static final String RESOURCE = "resource";
    private static final String CODE_VERIFIER = "code_verifier";
    private static final String CLIENT_ASSERTION_TYPE = "client_assertion_type";
    private static final String CLIENT_ASSERTION = "client_assertion";
    private final Map<String, Object> delegate;

    /**
     * @param parameters The access token request parameters, typically the decoded request body.
     */
    public AccessTokenRequest(@Nullable Map<String, Object> parameters) {
        this.delegate = parameters != null ? new HashMap<>(parameters) : new HashMap<>();
    }

    /**
     * REQUIRED. Value MUST be set to {@code authorization_code}.
     */
    @NonNull
    public String grantType() {
        return delegate.get(GRANT_TYPE).toString();
    }

    /**
     * @return Grant type. Value MUST be set to {@code authorization_code}.
     * @since 5.6.0
     */
    @NonNull
    public String getGrantType() {
        return toString(GRANT_TYPE);
    }

    /**
     * @return The authorization code received from the authorization server.
     * @since 5.6.0
     */
    @NonNull
    public String getCode() {
        return toString(CODE);
    }

    /**
     * @return Redirection URI, required if it was included in the authorization request, and if included its value
     * must be identical to the one in the authorization request.
     * @since 5.6.0
     */
    @Nullable
    public String getRedirectUri() {
        return toString(REDIRECT_URI);
    }

    /**
     * @return The client identifier, required if the client is not authenticating with the authorization server.
     * @since 5.6.0
     */
    @Nullable
    public String getClientId() {
        return toString(CLIENT_ID);
    }

    /**
     * @return The client secret
     * @since 5.6.0
     */
    @Nullable
    public String getClientSecret() {
        return toString(CLIENT_SECRET);
    }

    /**
     * Resource indicators sent with the {@code resource} parameter, which may be repeated to request an access token
     * usable at several resources. Each value is an absolute URI that identifies a target service or resource, and
     * must not include a fragment component. The authorization server must validate each value, as the client
     * controls it.
     *
     * @return The resource indicators, or an empty list if the request has no {@code resource} parameter.
     * @since 5.6.0
     * @see <a href="https://www.rfc-editor.org/info/rfc8707/#section-2.2">RFC 8707 2.2 Access Token Request</a>
     */
    @NonNull
    public List<String> getResource() {
        return toList(RESOURCE);
    }

    /**
     * PKCE code verifier, the high-entropy cryptographic random string the client created before the authorization
     * request. The authorization server transforms it with the code challenge method of the authorization request and
     * compares the result with the stored code challenge. It is 43 to 128 characters long and uses only the unreserved
     * characters {@code [A-Z] / [a-z] / [0-9] / "-" / "." / "_" / "~"}.
     *
     * @return The code verifier, or {@code null} if the request has no {@code code_verifier} parameter.
     * @since 5.6.0
     * @see <a href="https://www.rfc-editor.org/info/rfc7636/#section-4.5">RFC 7636 4.5 Client Sends the Authorization Code and the Code Verifier to the Token Endpoint</a>
     */
    @Nullable
    public String getCodeVerifier() {
        return toString(CODE_VERIFIER);
    }

    @Override
    public int size() {
        return delegate.size();
    }

    @Override
    public boolean isEmpty() {
        return delegate.isEmpty();
    }

    @Override
    public boolean containsKey(Object key) {
        return delegate.containsKey(key);
    }

    @Override
    public boolean containsValue(Object value) {
        return delegate.containsValue(value);
    }

    @Override
    public Object get(Object key) {
        return delegate.get(key);
    }

    @Override
    @Nullable
    public Object put(String key, Object value) {
        return delegate.put(key, value);
    }

    @Override
    public Object remove(Object key) {
        return delegate.remove(key);
    }

    @Override
    public void putAll(Map<? extends String, ?> m) {
        delegate.putAll(m);
    }

    @Override
    public void clear() {
        delegate.clear();
    }

    @Override
    public Set<String> keySet() {
        return delegate.keySet();
    }

    @Override
    public Collection<Object> values() {
        return delegate.values();
    }

    @Override
    public Set<Entry<String, Object>> entrySet() {
        return delegate.entrySet();
    }

    /**
     * Format of the assertion the client uses to authenticate. For JWT bearer client authentication, the value is
     * {@value #CLIENT_ASSERTION_TYPE_JWT_BEARER}.
     *
     * @return The client assertion type, or {@code null} if the request has no {@code client_assertion_type} parameter.
     * @since 5.6.0
     * @see <a href="https://www.rfc-editor.org/info/rfc7523/#section-2.2">RFC 7523 2.2 Using JWTs for Client Authentication</a>
     */
    @Nullable
    public String getClientAssertionType() {
        return toString(CLIENT_ASSERTION_TYPE);
    }

    /**
     * A single JWT the client uses to authenticate. It must not contain more than one JWT.
     *
     * @return The client assertion, or {@code null} if the request has no {@code client_assertion} parameter.
     * @since 5.6.0
     * @see <a href="https://www.rfc-editor.org/info/rfc7523/#section-2.2">RFC 7523 2.2 Using JWTs for Client Authentication</a>
     */
    @Nullable
    public String getClientAssertion() {
        return toString(CLIENT_ASSERTION);
    }

    @NonNull
    private List<String> toList(String key) {
        Object value = delegate.get(key);
        if (value == null) {
            return List.of();
        }
        List<String> result = new ArrayList<>();
        if (value instanceof Iterable<?> iterable) {
            for (Object element : iterable) {
                if (element != null && StringUtils.hasText(element.toString())) {
                    result.add(element.toString());
                }
            }
        } else if (value instanceof Object[] array) {
            for (Object element : array) {
                if (element != null && StringUtils.hasText(element.toString())) {
                    result.add(element.toString());
                }
            }
        } else if (StringUtils.hasText(value.toString())) {
            result.add(value.toString());
        }
        return result;
    }

    @Nullable
    private String toString(String key) {
        Object value = delegate.get(key);
        if (value == null) {
            return null;
        }
        return value.toString();
    }

}
