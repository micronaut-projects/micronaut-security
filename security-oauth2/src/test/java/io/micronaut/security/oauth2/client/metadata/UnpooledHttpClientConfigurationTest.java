package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.http.client.DefaultHttpClientConfiguration;
import io.micronaut.http.client.HttpClientConfiguration;
import org.junit.jupiter.api.Test;

import java.time.Duration;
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
    void theClientConfigurationIsUnpooledOnlyWithTheLoopbackOptOut() {
        HttpClientConfiguration defaultConfiguration = new DefaultHttpClientConfiguration();
        assertFalse(DefaultReactiveClientMetadataHttpClient.clientConfiguration(defaultConfiguration, true).getConnectionPoolConfiguration().isEnabled());
        assertTrue(DefaultReactiveClientMetadataHttpClient.clientConfiguration(defaultConfiguration, false).getConnectionPoolConfiguration().isEnabled());
        assertFalse(DefaultReactiveClientMetadataHttpClient.clientConfiguration(defaultConfiguration, true).isFollowRedirects());
        assertTrue(defaultConfiguration.getConnectionPoolConfiguration().isEnabled());
    }
}
