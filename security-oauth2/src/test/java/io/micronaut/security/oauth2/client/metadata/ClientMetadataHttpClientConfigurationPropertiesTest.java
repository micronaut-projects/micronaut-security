package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.context.ApplicationContext;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

class ClientMetadataHttpClientConfigurationPropertiesTest {

    static ClientMetadataHttpClientConfiguration configuration(boolean allowHttp, boolean allowCustomPorts, boolean allowLoopback) {
        return configuration(allowHttp, allowCustomPorts, allowLoopback, false);
    }

    static ClientMetadataHttpClientConfiguration configuration(boolean allowHttp, boolean allowCustomPorts, boolean allowLoopback, boolean allowRootPath) {
        ClientMetadataHttpClientConfigurationProperties configuration = new ClientMetadataHttpClientConfigurationProperties();
        configuration.setAllowRootPath(allowRootPath);
        configuration.setAllowHttp(allowHttp);
        configuration.setAllowCustomPorts(allowCustomPorts);
        configuration.setAllowLoopback(allowLoopback);
        return configuration;
    }

    @Test
    void everyOptOutIsOffByDefaultAndBindsToItsOwnProperty() {
        try (ApplicationContext ctx = ApplicationContext.run()) {
            assertOptOuts(ctx, false, false, false, false);
        }
        String prefix = "micronaut.security.oauth2.client-metadata.";
        try (ApplicationContext ctx = ApplicationContext.run(Map.of(prefix + "allow-http", true))) {
            assertOptOuts(ctx, true, false, false, false);
        }
        try (ApplicationContext ctx = ApplicationContext.run(Map.of(prefix + "allow-custom-ports", true))) {
            assertOptOuts(ctx, false, true, false, false);
        }
        try (ApplicationContext ctx = ApplicationContext.run(Map.of(prefix + "allow-loopback", true))) {
            assertOptOuts(ctx, false, false, true, false);
        }
        try (ApplicationContext ctx = ApplicationContext.run(Map.of(prefix + "allow-root-path", true))) {
            assertOptOuts(ctx, false, false, false, true);
        }
    }

    private static void assertOptOuts(ApplicationContext ctx, boolean http, boolean customPorts, boolean loopback, boolean rootPath) {
        assertOptOuts(ctx.getBean(ClientMetadataHttpClientConfiguration.class), http, customPorts, loopback, rootPath);
    }

    private static void assertOptOuts(ClientMetadataHttpClientConfiguration configuration, boolean http, boolean customPorts, boolean loopback, boolean rootPath) {
        assertEquals(http, configuration.isAllowHttp());
        assertEquals(customPorts, configuration.isAllowCustomPorts());
        assertEquals(loopback, configuration.isAllowLoopback());
        assertEquals(rootPath, configuration.isAllowRootPath());
    }

    @Test
    void everyOptOutIsOffByDefault() {
        ClientMetadataHttpClientConfigurationProperties configuration = new ClientMetadataHttpClientConfigurationProperties();
        assertFalse(configuration.isAllowHttp());
        assertFalse(configuration.isAllowCustomPorts());
        assertFalse(configuration.isAllowLoopback());
        assertFalse(configuration.isAllowRootPath());
        assertFalse(ClientMetadataHttpClientConfigurationProperties.DEFAULT_ALLOW_HTTP);
        assertFalse(ClientMetadataHttpClientConfigurationProperties.DEFAULT_ALLOW_CUSTOM_PORTS);
        assertFalse(ClientMetadataHttpClientConfigurationProperties.DEFAULT_ALLOW_LOOPBACK);
        assertFalse(ClientMetadataHttpClientConfigurationProperties.DEFAULT_ALLOW_ROOT_PATH);
    }

    @Test
    void everySetterSetsItsOwnProperty() {
        assertOptOuts(configuration(true, false, false), true, false, false, false);
        assertOptOuts(configuration(false, true, false), false, true, false, false);
        assertOptOuts(configuration(false, false, true), false, false, true, false);
        assertOptOuts(configuration(false, false, false, true), false, false, false, true);
        assertOptOuts(configuration(true, true, true, false), true, true, true, false);
    }

    @Test
    void bindsUnderThePrefixOfTheModule() {
        assertEquals("micronaut.security.oauth2.client-metadata", ClientMetadataHttpClientConfiguration.PREFIX);
        try (ApplicationContext ctx = ApplicationContext.run(Map.of(
            "micronaut.security.oauth2.client-metadata.allow-http", "true",
            "micronaut.security.oauth2.client-metadata.allow-custom-ports", "true",
            "micronaut.security.oauth2.client-metadata.allow-loopback", "true",
            "micronaut.security.oauth2.client-metadata.allow-root-path", "true"))) {
            assertInstanceOf(ClientMetadataHttpClientConfigurationProperties.class, ctx.getBean(ClientMetadataHttpClientConfiguration.class));
            assertOptOuts(ctx.getBean(ClientMetadataHttpClientConfiguration.class), true, true, true, true);
        }
    }
}
