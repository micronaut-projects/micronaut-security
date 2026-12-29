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
package io.micronaut.security.oauth2.endpoint.token.request.clientauth;

import io.micronaut.core.annotation.Internal;

/**
 * Marks the {@link ClientAssertionGenerator} that signs with the private key configured in
 * {@code token.client-assertion.private-key}, so that the token endpoint client picks it, or an application
 * generator, from the configuration rather than from bean resolution.
 *
 * <p>It has no dependency on Nimbus JOSE + JWT, so checking for it works without {@code micronaut-security-jwt}. It
 * extends the blocking {@link ClientAssertionGenerator}, so the token endpoint client signs on the blocking executor.</p>
 *
 * @since 5.6.0
 */
@Internal
public interface LocalClientAssertionGenerator extends ClientAssertionGenerator {
}
