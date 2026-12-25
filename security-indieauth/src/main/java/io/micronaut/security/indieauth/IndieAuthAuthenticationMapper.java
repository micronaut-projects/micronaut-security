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

import io.micronaut.context.annotation.DefaultImplementation;
import io.micronaut.core.annotation.Experimental;
import io.micronaut.security.authentication.AuthenticationResponse;
import io.micronaut.security.oauth2.endpoint.authorization.state.State;
import org.jspecify.annotations.Nullable;
import org.reactivestreams.Publisher;

/**
 * Creates the authentication of a user who signed in with IndieAuth. Anyone who owns a website can sign in, so
 * replace the default implementation with {@code @Replaces(IndieAuthAuthenticationMapper.class)} to grant roles or
 * to refuse users.
 *
 * <p>The default implementation accepts every user. The authentication is named after the profile URL, has no
 * roles, and has the attributes {@code oauth2Provider} ({@code indieauth}), {@code me}, {@code issuer} when the
 * authorization server has an issuer identifier, and {@code profile} when the server returned profile information.</p>
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Experimental
@DefaultImplementation(DefaultIndieAuthAuthenticationMapper.class)
public interface IndieAuthAuthenticationMapper {

    /**
     * Creates the authentication of a user whose profile URL the authorization server confirmed.
     *
     * @param profile The user identified by the authorization server
     * @param state The state of the authorization request, or {@code null}
     * @return A publisher of a single successful or failed authentication response
     */
    Publisher<AuthenticationResponse> createAuthenticationResponse(IndieAuthProfile profile, @Nullable State state);
}
