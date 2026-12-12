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

import org.jspecify.annotations.Nullable;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * What the callback needs to know about the login: the profile URL the user entered, and the authorization server
 * discovered from it. It travels in a cookie the browser controls, so the callback never trusts it on its own.
 *
 * @param me The canonical profile URL the user entered
 * @param authorizationEndpoint The authorization endpoint the user was redirected to
 * @param issuer The issuer identifier of the authorization server, or {@code null} if it has no metadata
 * @author Sergio del Amo
 * @since 5.6.0
 */
record IndieAuthRequest(URI me, URI authorizationEndpoint, @Nullable String issuer) {

    private static final String SEPARATOR = ".";
    private static final int PARTS = 3;

    /**
     * @return The request as a string that is safe in a cookie value
     */
    String encode() {
        return encode(me.toString()) + SEPARATOR + encode(authorizationEndpoint.toString()) + SEPARATOR + encode(issuer == null ? "" : issuer);
    }

    /**
     * @param value A value created by {@link #encode()}
     * @return The request, or {@code null} if the value is not valid
     */
    static @Nullable IndieAuthRequest decode(@Nullable String value) {
        if (value == null) {
            return null;
        }
        String[] parts = value.split("\\.", -1);
        if (parts.length != PARTS) {
            return null;
        }
        try {
            String issuer = decodePart(parts[2]);
            return new IndieAuthRequest(URI.create(decodePart(parts[0])), URI.create(decodePart(parts[1])), issuer.isEmpty() ? null : issuer);
        } catch (IllegalArgumentException _) {
            return null;
        }
    }

    private static String encode(String value) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }

    private static String decodePart(String value) {
        return new String(Base64.getUrlDecoder().decode(value), StandardCharsets.UTF_8);
    }
}
