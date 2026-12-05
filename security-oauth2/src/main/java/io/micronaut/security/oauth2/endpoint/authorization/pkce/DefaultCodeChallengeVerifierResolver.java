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
package io.micronaut.security.oauth2.endpoint.authorization.pkce;

import io.micronaut.context.exceptions.ConfigurationException;
import io.micronaut.security.oauth2.metadata.OauthAuthorizationServerControllerConfiguration;
import io.micronaut.security.oauth2.metadata.OauthAuthorizationServerControllerConfigurationProperties;
import jakarta.inject.Singleton;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * {@link CodeChallengeVerifierResolver} that accepts the methods of
 * {@link OauthAuthorizationServerControllerConfiguration#getCodeChallengeMethodsSupported()}.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Singleton
public class DefaultCodeChallengeVerifierResolver implements CodeChallengeVerifierResolver {

    private final Map<String, CodeChallengeVerifier> verifiers;

    /**
     * @param configuration Authorization server configuration
     * @param codeChallengeVerifiers Code challenge verifier beans
     * @throws ConfigurationException if a configured method has no {@link CodeChallengeVerifier} bean of the same name.
     */
    public DefaultCodeChallengeVerifierResolver(OauthAuthorizationServerControllerConfiguration configuration,
                                                List<CodeChallengeVerifier> codeChallengeVerifiers) {
        Map<String, CodeChallengeVerifier> accepted = new LinkedHashMap<>();
        for (String method : configuration.getCodeChallengeMethodsSupported()) {
            CodeChallengeVerifier verifier = codeChallengeVerifiers.stream()
                .filter(v -> v.getName().equals(method))
                .findFirst()
                .orElseThrow(() -> new ConfigurationException("No code challenge verifier supports the method '" + method
                    + "' set in " + OauthAuthorizationServerControllerConfigurationProperties.PREFIX + ".code-challenge-methods-supported"));
            accepted.putIfAbsent(method, verifier);
        }
        this.verifiers = Collections.unmodifiableMap(accepted);
    }

    @Override
    @NonNull
    public List<String> getCodeChallengeMethodsSupported() {
        return List.copyOf(verifiers.keySet());
    }

    @Override
    @Nullable
    public CodeChallengeVerifier find(@Nullable String codeChallengeMethod) {
        return codeChallengeMethod == null ? null : verifiers.get(codeChallengeMethod);
    }
}
