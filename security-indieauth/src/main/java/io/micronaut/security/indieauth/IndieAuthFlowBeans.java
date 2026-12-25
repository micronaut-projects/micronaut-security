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

import io.micronaut.security.oauth2.endpoint.authorization.pkce.PkceFactory;
import io.micronaut.security.oauth2.endpoint.authorization.pkce.persistence.PkcePersistence;
import io.micronaut.security.oauth2.endpoint.authorization.state.StateFactory;
import io.micronaut.security.oauth2.endpoint.authorization.state.StateSerDes;
import io.micronaut.security.oauth2.endpoint.authorization.state.validation.StateValidator;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;

/**
 * The beans the IndieAuth flow keeps between the login and the callback: state, PKCE and the request persistence.
 * Each is {@code null} when its configuration disables it.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Singleton
final class IndieAuthFlowBeans {

    private final @Nullable StateFactory stateFactory;
    private final @Nullable StateSerDes stateSerDes;
    private final @Nullable StateValidator stateValidator;
    private final @Nullable PkceFactory pkceFactory;
    private final @Nullable PkcePersistence pkcePersistence;
    private final @Nullable IndieAuthRequestPersistence requestPersistence;

    /**
     * @param stateFactory Creates the state, {@code null} if state is disabled
     * @param stateSerDes Reads the state, {@code null} if state is disabled
     * @param stateValidator Validates the state, {@code null} if state is disabled
     * @param pkceFactory Creates the PKCE challenge, {@code null} if PKCE is disabled
     * @param pkcePersistence Reads the PKCE code verifier, {@code null} if PKCE is disabled
     * @param requestPersistence Keeps the request between the login and the callback
     */
    IndieAuthFlowBeans(@Nullable StateFactory stateFactory,
                       @Nullable StateSerDes stateSerDes,
                       @Nullable StateValidator stateValidator,
                       @Nullable PkceFactory pkceFactory,
                       @Nullable PkcePersistence pkcePersistence,
                       @Nullable IndieAuthRequestPersistence requestPersistence) {
        this.stateFactory = stateFactory;
        this.stateSerDes = stateSerDes;
        this.stateValidator = stateValidator;
        this.pkceFactory = pkceFactory;
        this.pkcePersistence = pkcePersistence;
        this.requestPersistence = requestPersistence;
    }

    @Nullable StateFactory stateFactory() {
        return stateFactory;
    }

    @Nullable StateSerDes stateSerDes() {
        return stateSerDes;
    }

    @Nullable StateValidator stateValidator() {
        return stateValidator;
    }

    @Nullable PkceFactory pkceFactory() {
        return pkceFactory;
    }

    @Nullable PkcePersistence pkcePersistence() {
        return pkcePersistence;
    }

    @Nullable IndieAuthRequestPersistence requestPersistence() {
        return requestPersistence;
    }
}
