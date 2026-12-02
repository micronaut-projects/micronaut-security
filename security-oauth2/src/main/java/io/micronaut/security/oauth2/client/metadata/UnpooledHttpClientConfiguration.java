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

import io.micronaut.core.annotation.Internal;
import io.micronaut.http.client.HttpClientConfiguration;
import org.jspecify.annotations.Nullable;

/**
 * A copy of an {@link HttpClientConfiguration} with a connection pool of its own, which is disabled: every request opens a
 * connection, which is closed after it. The copied configuration is not modified.
 *
 * @since 5.6.0
 */
@Internal
final class UnpooledHttpClientConfiguration extends HttpClientConfiguration {

    private final HttpClientConfiguration delegate;
    private final ConnectionPoolConfiguration connectionPoolConfiguration = new ConnectionPoolConfiguration();

    /**
     * @param delegate The configuration to copy the settings from
     */
    UnpooledHttpClientConfiguration(HttpClientConfiguration delegate) {
        super(delegate);
        this.delegate = delegate;
        connectionPoolConfiguration.setEnabled(false);
    }

    @Override
    public ConnectionPoolConfiguration getConnectionPoolConfiguration() {
        return connectionPoolConfiguration;
    }

    @Override
    public @Nullable WebSocketCompressionConfiguration getWebSocketCompressionConfiguration() {
        return delegate.getWebSocketCompressionConfiguration();
    }

    @Override
    public @Nullable Http2ClientConfiguration getHttp2Configuration() {
        return delegate.getHttp2Configuration();
    }
}
