package io.micronaut.security.x509;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Replaces;
import io.micronaut.context.annotation.Requires;
import io.micronaut.context.exceptions.BeanInstantiationException;
import io.micronaut.context.exceptions.ConfigurationException;
import io.micronaut.runtime.server.EmbeddedServer;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

class X509CustomConfigurationTest {

    private static final String SPEC_NAME = "X509CustomConfigurationTest";

    /**
     * Only {@link X509ConfigurationProperties} is created eagerly. A custom {@link X509Configuration} bean with an
     * invalid regex lets the server start, and {@link X509AuthenticationFetcher} fails when it is first created.
     */
    @Test
    void aCustomConfigurationWithAnInvalidSubjectDnRegexFailsWhenTheFetcherIsCreated() {
        try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, Map.of(
                "spec.name", SPEC_NAME,
                X509ConfigurationProperties.PREFIX + ".enabled", true
        ))) {
            ApplicationContext ctx = server.getApplicationContext();
            assertInstanceOf(TwoCapturingGroupsX509Configuration.class, ctx.getBean(X509Configuration.class));

            BeanInstantiationException e = assertThrows(BeanInstantiationException.class, () -> ctx.getBean(X509AuthenticationFetcher.class));

            Throwable current = e;
            while (current != null && !(current instanceof ConfigurationException)) {
                current = current.getCause();
            }
            assertInstanceOf(ConfigurationException.class, current, "expected a ConfigurationException in the cause chain of " + e);
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Replaces(X509ConfigurationProperties.class)
    @Singleton
    static class TwoCapturingGroupsX509Configuration implements X509Configuration {

        @Override
        public String getSubjectDnRegex() {
            return "(CN)=(.*?)(?:,|$)";
        }

        @Override
        public boolean isEnabled() {
            return true;
        }
    }
}
