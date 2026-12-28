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
import io.micronaut.core.annotation.Internal;
import io.micronaut.security.oauth2.metadata.OauthAuthorizationServerControllerConfiguration;
import io.micronaut.security.oauth2.metadata.OauthAuthorizationServerControllerConfigurationProperties;
import jakarta.inject.Singleton;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * {@link CodeChallengeVerifier} that accepts the methods of
 * {@link OauthAuthorizationServerControllerConfiguration#getCodeChallengeMethodsSupported()}.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Internal
@Singleton
final class DefaultCodeChallengeVerifier implements CodeChallengeVerifier {

    private final Map<String, CodeChallengeMethod> methods;

    /**
     * @param configuration Authorization server configuration
     * @param codeChallengeMethods Code challenge method beans by the name of their {@link jakarta.inject.Named} qualifier. Injecting them fails if two beans share a name.
     * @throws ConfigurationException if the {@link jakarta.inject.Named} qualifier of a bean differs from its {@link CodeChallengeMethod#getName()}, or a configured method has no {@link CodeChallengeMethod} bean of the same name.
     */
    DefaultCodeChallengeVerifier(OauthAuthorizationServerControllerConfiguration configuration,
                                 Map<String, CodeChallengeMethod> codeChallengeMethods) {
        codeChallengeMethods.forEach((name, method) -> {
            if (!name.equals(method.getName())) {
                throw new ConfigurationException("The code challenge method bean " + method.getClass().getName() + " is qualified as '" + name
                    + "' but its name is '" + method.getName() + "'. Annotate it with @Named(\"" + method.getName() + "\")");
            }
        });
        Map<String, CodeChallengeMethod> accepted = new LinkedHashMap<>();
        for (String name : configuration.getCodeChallengeMethodsSupported()) {
            CodeChallengeMethod method = codeChallengeMethods.get(name);
            if (method == null) {
                throw new ConfigurationException("No code challenge method bean is named '" + name
                    + "' set in " + OauthAuthorizationServerControllerConfigurationProperties.PREFIX + ".code-challenge-methods-supported");
            }
            accepted.putIfAbsent(name, method);
        }
        this.methods = Collections.unmodifiableMap(accepted);
    }

    @Override
    @NonNull
    public List<String> getCodeChallengeMethodsSupported() {
        return List.copyOf(methods.keySet());
    }

    @Override
    public boolean isSupported(@Nullable String codeChallengeMethod) {
        return codeChallengeMethod != null && methods.containsKey(codeChallengeMethod);
    }

    @Override
    public boolean verify(@Nullable String codeVerifier, @Nullable String codeChallenge, @Nullable String codeChallengeMethod) {
        if (codeChallenge == null) {
            return codeVerifier == null;
        }
        CodeChallengeMethod method = codeChallengeMethod == null ? null : methods.get(codeChallengeMethod);
        if (method == null || !CodeChallengeVerifier.isWellFormed(codeVerifier)) {
            return false;
        }
        return MessageDigest.isEqual(method.codeChallenge(codeVerifier).getBytes(StandardCharsets.UTF_8),
            codeChallenge.getBytes(StandardCharsets.UTF_8));
    }
}
