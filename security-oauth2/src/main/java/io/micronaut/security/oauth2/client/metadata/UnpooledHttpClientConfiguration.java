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
 * A copy of an {@link HttpClientConfiguration} with a copy of its connection pool configuration, which is disabled: every
 * request opens a connection, which is closed after it. The limits of the pool, such as the number of connections per host
 * and the acquire timeout, still apply, as the HTTP client enforces them whether the pool is enabled or not. The copied
 * configuration is not modified.
 *
 * @since 5.6.0
 */
@Internal
final class UnpooledHttpClientConfiguration extends HttpClientConfiguration {

    private final HttpClientConfiguration delegate;
    private final ConnectionPoolConfiguration connectionPoolConfiguration;

    /**
     * @param delegate The configuration to copy the settings from
     */
    UnpooledHttpClientConfiguration(HttpClientConfiguration delegate) {
        super(delegate);
        this.delegate = delegate;
        this.connectionPoolConfiguration = disabledCopy(delegate.getConnectionPoolConfiguration());
    }

    /**
     * @param pool A connection pool configuration
     * @return A copy of every setting of the pool configuration of Micronaut Core 5.2.26, but disabled
     */
    static ConnectionPoolConfiguration disabledCopy(ConnectionPoolConfiguration pool) {
        ConnectionPoolConfiguration copy = new ConnectionPoolConfiguration();
        copy.setMaxPendingConnections(pool.getMaxPendingConnections());
        copy.setMaxConcurrentRequestsPerHttp2Connection(pool.getMaxConcurrentRequestsPerHttp2Connection());
        copy.setMaxConcurrentHttp1Connections(pool.getMaxConcurrentHttp1Connections());
        copy.setMaxConcurrentHttp2Connections(pool.getMaxConcurrentHttp2Connections());
        copy.setMaxPendingAcquires(pool.getMaxPendingAcquires());
        copy.setAcquireTimeout(pool.getAcquireTimeout().orElse(null));
        copy.setConnectionLocality(pool.getConnectionLocality());
        copy.setVersion(pool.getVersion());
        copy.setEnabled(false);
        return copy;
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
