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
package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.context.annotation.Requires;
import io.micronaut.core.annotation.Internal;
import io.micronaut.http.ssl.ClientSslConfiguration;
import io.micronaut.http.ssl.SslConfiguration;
import jakarta.inject.Singleton;

/**
 * {@link ClientMetadataSsl} which verifies the certificate of the host with the trusted certificates of the JDK, and
 * presents no client certificate.
 *
 * @since 5.6.0
 */
@Internal
@Singleton
@Requires(classes = ClientSslConfiguration.class)
final class DefaultClientMetadataSsl implements ClientMetadataSsl {

    @Override
    public SslConfiguration sslConfiguration() {
        return new ClientSslConfiguration();
    }
}
