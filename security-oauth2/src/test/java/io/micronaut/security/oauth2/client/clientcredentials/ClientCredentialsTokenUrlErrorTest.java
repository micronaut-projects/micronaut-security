package io.micronaut.security.oauth2.client.clientcredentials;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Requires;
import io.micronaut.context.exceptions.ConfigurationException;
import io.micronaut.core.io.socket.SocketUtils;
import io.micronaut.discovery.exceptions.NoAvailableServiceException;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.client.annotation.Client;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Issue 2179: a token url without {@code https://} made every call of a client decorated by the client credentials filter
 * fail with {@code NoAvailableServiceException: No available services for ID: Load balancer contains no servers}.
 */
class ClientCredentialsTokenUrlErrorTest {

    private static final String SPEC_NAME = "ClientCredentialsTokenUrlErrorTest";

    @Test
    void declarativeClientCallNamesTheTokenUrl() {
        Map<String, Object> config = Map.of(
            "spec.name", SPEC_NAME,
            "micronaut.http.services.inventory.url", "http://localhost:" + SocketUtils.findAvailableTcpPort(),
            "micronaut.security.oauth2.clients.companyauthserver.client-id", "client-id-fixture",
            "micronaut.security.oauth2.clients.companyauthserver.client-secret", "client-secret-fixture-not-a-secret",
            "micronaut.security.oauth2.clients.companyauthserver.client-credentials.service-id-regex", "inventory",
            "micronaut.security.oauth2.clients.companyauthserver.token.url", "foo.bar/token");
        try (ApplicationContext ctx = ApplicationContext.run(config)) {
            InventoryClient client = ctx.getBean(InventoryClient.class);
            RuntimeException e = assertThrows(RuntimeException.class, client::items);
            ConfigurationException configurationException = findConfigurationException(e);
            assertNotNull(configurationException, () -> "expected a ConfigurationException in the cause chain of " + e);
            assertEquals("Invalid token endpoint URL [foo.bar/token] for OAuth 2.0 client [companyauthserver] "
                    + "(micronaut.security.oauth2.clients.companyauthserver.token.url): the URL has no scheme, so the request cannot be sent to any host. "
                    + "Set an absolute URL which starts with https:// (or http://), for example [https://foo.bar/token]. "
                    + "A URL without a scheme is only valid as a path relative to micronaut.http.services.companyauthserver.url, which is not configured.",
                configurationException.getMessage());
            assertInstanceOf(NoAvailableServiceException.class, configurationException.getCause());
        }
    }

    private static ConfigurationException findConfigurationException(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            if (t instanceof ConfigurationException configurationException) {
                return configurationException;
            }
        }
        return null;
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Client(id = "inventory")
    interface InventoryClient {
        @Get("/items")
        String items();
    }
}
