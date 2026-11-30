/*
 * Copyright 2017-2023 original authors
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
package io.micronaut.security.oauth2.grants;

import org.jspecify.annotations.Nullable;

import java.util.HashMap;
import java.util.Map;

/**
 * An implementation of {@link HashMap} that also implements {@link SecureGrant}.
 *
 * @author James Kleeh
 * @since 1.2.0
 */
public class SecureGrantMap extends HashMap<String, String> implements SecureGrant, AsMap {

    /**
     * @param initialCapacity The initial capacity
     */
    public SecureGrantMap(int initialCapacity) {
        super(initialCapacity);
    }

    /**
     * Default constructor.
     */
    public SecureGrantMap() {
        super();
    }

    /**
     * @return This grant's form parameters
     * @since 5.6.0
     */
    @Override
    public Map<String, String> toMap() {
        return this;
    }

    @Override
    public void setClientId(String clientId) {
        put(KEY_CLIENT_ID, clientId);
    }

    @Override
    public void setClientSecret(String clientSecret) {
        put(KEY_CLIENT_SECRET, clientSecret);
    }

    @Override
    public void setClientAssertion(@Nullable String clientAssertion) {
        putOrRemove(KEY_CLIENT_ASSERTION, clientAssertion);
    }

    @Override
    public void setClientAssertionType(@Nullable String clientAssertionType) {
        putOrRemove(KEY_CLIENT_ASSERTION_TYPE, clientAssertionType);
    }

    private void putOrRemove(String key, @Nullable String value) {
        if (value == null) {
            remove(key);
        } else {
            put(key, value);
        }
    }
}
