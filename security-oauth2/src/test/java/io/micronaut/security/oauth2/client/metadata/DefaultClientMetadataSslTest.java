package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.http.ssl.ClientSslConfiguration;
import io.micronaut.http.ssl.SslConfiguration;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DefaultClientMetadataSslTest {

    private final DefaultClientMetadataSsl ssl = new DefaultClientMetadataSsl();

    @Test
    void verifiesCertificatesWithTheTrustedCertificatesOfTheJdkAndPresentsNoClientCertificate() {
        ClientSslConfiguration configuration = assertInstanceOf(ClientSslConfiguration.class, ssl.sslConfiguration());
        assertTrue(configuration.isEnabled());
        assertFalse(configuration.isInsecureTrustAllCertificates());
        assertTrue(configuration.getKeyStore().getPath().isEmpty());
        assertTrue(configuration.getTrustStore().getPath().isEmpty());
    }

    /**
     * The HTTP client may modify the configuration it is given.
     */
    @Test
    void returnsANewConfigurationEveryTime() {
        SslConfiguration first = ssl.sslConfiguration();
        assertNotSame(first, ssl.sslConfiguration());
    }
}
