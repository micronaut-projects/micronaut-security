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
    private static final String GRANT_TYPE = "grant_type";
    private static final String CODE = "code";
    private static final String REDIRECT_URI = "redirect_uri";
    private static final String CLIENT_ID = "client_id";
    private static final String CLIENT_SECRET = "client_secret";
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

    @Nullable
    private String toString(String key) {
        Object value = delegate.get(key);
        if (value == null) {
            return null;
        }
        return value.toString();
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
}
