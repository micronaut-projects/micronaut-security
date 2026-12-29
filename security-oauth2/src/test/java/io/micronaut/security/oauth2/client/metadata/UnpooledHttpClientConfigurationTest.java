package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.http.client.DefaultHttpClientConfiguration;
import io.micronaut.http.client.HttpClientConfiguration;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.time.Duration;
import java.util.List;
import java.util.stream.Stream;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

class UnpooledHttpClientConfigurationTest {

    @Test
    void disablesAConnectionPoolOfItsOwn() {
        DefaultHttpClientConfiguration defaultConfiguration = new DefaultHttpClientConfiguration();
        defaultConfiguration.setReadTimeout(Duration.ofSeconds(7));
        UnpooledHttpClientConfiguration configuration = new UnpooledHttpClientConfiguration(defaultConfiguration);

        assertFalse(configuration.getConnectionPoolConfiguration().isEnabled());
        assertNotSame(defaultConfiguration.getConnectionPoolConfiguration(), configuration.getConnectionPoolConfiguration());
        // the copied configuration is not modified, and its other settings are kept
        assertTrue(defaultConfiguration.getConnectionPoolConfiguration().isEnabled());
        assertEquals(Optional.of(Duration.ofSeconds(7)), configuration.getReadTimeout());
        assertSame(defaultConfiguration.getHttp2Configuration(), configuration.getHttp2Configuration());
        assertSame(defaultConfiguration.getWebSocketCompressionConfiguration(), configuration.getWebSocketCompressionConfiguration());
    }

    @Test
    void keepsTheLimitsOfThePool() {
        DefaultHttpClientConfiguration defaultConfiguration = new DefaultHttpClientConfiguration();
        HttpClientConfiguration.ConnectionPoolConfiguration pool = defaultConfiguration.getConnectionPoolConfiguration();
        pool.setMaxConcurrentHttp1Connections(1);
        pool.setAcquireTimeout(Duration.ofMillis(1234));
        pool.setMaxPendingConnections(2);
        pool.setMaxPendingAcquires(3);
        pool.setMaxConcurrentHttp2Connections(5);
        pool.setMaxConcurrentRequestsPerHttp2Connection(6);
        pool.setConnectionLocality(HttpClientConfiguration.ConnectionPoolConfiguration.ConnectionLocality.ENFORCED_ALWAYS);
        pool.setVersion(HttpClientConfiguration.ConnectionPoolConfiguration.PoolVersion.V4_0);

        HttpClientConfiguration.ConnectionPoolConfiguration copy = new UnpooledHttpClientConfiguration(defaultConfiguration).getConnectionPoolConfiguration();

        assertFalse(copy.isEnabled());
        assertEquals(1, copy.getMaxConcurrentHttp1Connections());
        assertEquals(Optional.of(Duration.ofMillis(1234)), copy.getAcquireTimeout());
        assertEquals(2, copy.getMaxPendingConnections());
        assertEquals(3, copy.getMaxPendingAcquires());
        assertEquals(5, copy.getMaxConcurrentHttp2Connections());
        assertEquals(6, copy.getMaxConcurrentRequestsPerHttp2Connection());
        assertEquals(HttpClientConfiguration.ConnectionPoolConfiguration.ConnectionLocality.ENFORCED_ALWAYS, copy.getConnectionLocality());
        assertEquals(HttpClientConfiguration.ConnectionPoolConfiguration.PoolVersion.V4_0, copy.getVersion());
        assertTrue(pool.isEnabled());
        assertEquals(1, pool.getMaxConcurrentHttp1Connections());
    }

    /**
     * Every setting of the pool configuration is copied, also one a later version of Micronaut Core adds: this fails then.
     */
    @Test
    void copiesEveryFieldOfThePoolConfiguration() throws IllegalAccessException {
        HttpClientConfiguration.ConnectionPoolConfiguration pool = new HttpClientConfiguration.ConnectionPoolConfiguration();
        pool.setAcquireTimeout(Duration.ofSeconds(9));
        HttpClientConfiguration.ConnectionPoolConfiguration copy = UnpooledHttpClientConfiguration.disabledCopy(pool);
        for (Field field : HttpClientConfiguration.ConnectionPoolConfiguration.class.getDeclaredFields()) {
            if (Modifier.isStatic(field.getModifiers()) || field.getName().equals("enabled")) {
                continue;
            }
            field.setAccessible(true);
            assertEquals(field.get(pool), field.get(copy), field.getName());
        }
        assertEquals(List.of("acquireTimeout", "connectionLocality", "enabled", "maxConcurrentHttp1Connections",
                "maxConcurrentHttp2Connections", "maxConcurrentRequestsPerHttp2Connection", "maxPendingAcquires", "maxPendingConnections", "version"),
            Stream.of(HttpClientConfiguration.ConnectionPoolConfiguration.class.getDeclaredFields())
                .filter(field -> !Modifier.isStatic(field.getModifiers())).map(Field::getName).sorted().toList());
    }

    @Test
    void theMetadataClientDisablesReuseAndPreservesConnectionLimits() {
        HttpClientConfiguration defaultConfiguration = new DefaultHttpClientConfiguration();
        defaultConfiguration.getConnectionPoolConfiguration().setMaxConcurrentHttp1Connections(3);
        HttpClientConfiguration metadata = DefaultReactiveClientMetadataHttpClient.clientConfiguration(defaultConfiguration);
        assertFalse(metadata.getConnectionPoolConfiguration().isEnabled());
        assertEquals(3, metadata.getConnectionPoolConfiguration().getMaxConcurrentHttp1Connections());
        assertFalse(metadata.isFollowRedirects());
        assertTrue(defaultConfiguration.getConnectionPoolConfiguration().isEnabled());
    }
}
