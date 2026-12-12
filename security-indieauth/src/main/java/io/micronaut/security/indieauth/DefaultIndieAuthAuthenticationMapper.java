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

import io.micronaut.security.authentication.AuthenticationResponse;
import io.micronaut.security.oauth2.endpoint.authorization.state.State;
import io.micronaut.security.oauth2.endpoint.token.response.OauthAuthenticationMapper;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;
import org.reactivestreams.Publisher;
import reactor.core.publisher.Mono;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

/**
 * Default {@link IndieAuthAuthenticationMapper}: accepts every user, without roles.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Singleton
final class DefaultIndieAuthAuthenticationMapper implements IndieAuthAuthenticationMapper {

    static final String ATTRIBUTE_ME = "me";
    static final String ATTRIBUTE_ISSUER = "issuer";
    static final String ATTRIBUTE_PROFILE = "profile";

    @Override
    public Publisher<AuthenticationResponse> createAuthenticationResponse(IndieAuthProfile profile, @Nullable State state) {
        Map<String, Object> attributes = new HashMap<>();
        attributes.put(OauthAuthenticationMapper.PROVIDER_KEY, IndieAuthConfiguration.CLIENT_NAME);
        attributes.put(ATTRIBUTE_ME, profile.me());
        if (profile.issuer() != null) {
            attributes.put(ATTRIBUTE_ISSUER, profile.issuer());
        }
        if (profile.profile() != null) {
            attributes.put(ATTRIBUTE_PROFILE, profile.profile());
        }
        return Mono.just(AuthenticationResponse.success(profile.me(), Collections.emptyList(), attributes));
    }
}
