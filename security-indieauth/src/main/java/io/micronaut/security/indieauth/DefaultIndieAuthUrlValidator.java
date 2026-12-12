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

import jakarta.inject.Singleton;

import java.net.InetAddress;
import java.net.URI;
import java.util.Locale;

/**
 * Default {@link IndieAuthUrlValidator}.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Singleton
final class DefaultIndieAuthUrlValidator implements IndieAuthUrlValidator {

    private static final String HTTPS = "https";
    private static final String HTTP = "http";
    private static final String LOCALHOST = "localhost";

    private final IndieAuthConfiguration configuration;

    DefaultIndieAuthUrlValidator(IndieAuthConfiguration configuration) {
        this.configuration = configuration;
    }

    @Override
    public boolean isAllowed(URI url) {
        if (!url.isAbsolute() || url.isOpaque() || url.getRawUserInfo() != null) {
            return false;
        }
        String scheme = url.getScheme().toLowerCase(Locale.ROOT);
        if (!HTTPS.equals(scheme) && !(HTTP.equals(scheme) && configuration.isAllowHttp())) {
            return false;
        }
        String host = url.getHost();
        if (host == null || host.isEmpty()) {
            return false;
        }
        if (configuration.isAllowPrivateAddresses()) {
            return true;
        }
        String name = host.toLowerCase(Locale.ROOT);
        if (name.endsWith(".")) {
            name = name.substring(0, name.length() - 1);
        }
        if (LOCALHOST.equals(name) || name.endsWith("." + LOCALHOST)) {
            return false;
        }
        InetAddress literal = BlockedAddresses.literal(host);
        return literal == null || !BlockedAddresses.isBlocked(literal);
    }
}
