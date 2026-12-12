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

import io.micronaut.core.annotation.Experimental;
import org.jspecify.annotations.Nullable;

import java.util.Map;

/**
 * The user identified by an IndieAuth authorization server, after the client confirmed that the server is authorized
 * to make claims about the profile URL.
 *
 * @param me The canonical profile URL of the user
 * @param issuer The issuer identifier of the authorization server, or {@code null} if it was discovered without metadata
 * @param profile The {@code name}, {@code url}, {@code photo} and {@code email} the authorization server returned, or
 *                {@code null} if it returned no profile. This information is not authoritative: do not identify
 *                users or make authorization decisions with it.
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Experimental
public record IndieAuthProfile(String me, @Nullable String issuer, @Nullable Map<String, String> profile) {

    /**
     * Creates a profile with a copy of the profile information.
     *
     * @param me The canonical profile URL of the user
     * @param issuer The issuer identifier of the authorization server, or {@code null}
     * @param profile The profile information, copied, or {@code null}
     */
    public IndieAuthProfile {
        profile = profile == null ? null : Map.copyOf(profile);
    }
}
