package io.micronaut.security.oauth2.client.secret;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Requires;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DefaultClientSecretGeneratorTest {

    private static final String SPEC_NAME = "DefaultClientSecretGeneratorTest";

    @Test
    void secretIsTheHexadecimalRepresentationOfA256BitValue() {
        String secret = new DefaultClientSecretGenerator().generate();
        assertEquals(64, secret.length());
        assertTrue(secret.matches("[0-9a-f]{64}"), "client secret must be lowercase hexadecimal");
    }

    @Test
    void secretsAreNotRepeated() {
        ClientSecretGenerator generator = new DefaultClientSecretGenerator();
        Set<String> secrets = new HashSet<>();
        for (int i = 0; i < 1_000; i++) {
            assertTrue(secrets.add(generator.generate()), "client secret was generated twice");
        }
    }

    @Test
    void defaultGeneratorIsRegisteredAsABean() {
        try (ApplicationContext context = ApplicationContext.run()) {
            assertInstanceOf(DefaultClientSecretGenerator.class, context.getBean(ClientSecretGenerator.class));
        }
    }

    @Test
    void defaultGeneratorIsNotRegisteredWhenOauth2IsDisabled() {
        try (ApplicationContext context = ApplicationContext.run(Map.of("micronaut.security.oauth2.enabled", "false"))) {
            assertTrue(context.findBean(ClientSecretGenerator.class).isEmpty());
        }
    }

    @Test
    void userDefinedGeneratorTakesPrecedence() {
        try (ApplicationContext context = ApplicationContext.run(Map.of("spec.name", SPEC_NAME))) {
            assertInstanceOf(CustomClientSecretGenerator.class, context.getBean(ClientSecretGenerator.class));
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class CustomClientSecretGenerator implements ClientSecretGenerator {
        @Override
        public String generate() {
            return "test-fixture-not-a-secret";
        }
    }
}
