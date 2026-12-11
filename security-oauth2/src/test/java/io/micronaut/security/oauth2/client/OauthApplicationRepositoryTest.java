package io.micronaut.security.oauth2.client;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Requires;
import io.micronaut.security.oauth2.client.id.ClientIdGenerator;
import io.micronaut.security.oauth2.client.secret.ClientSecretGenerator;
import jakarta.inject.Singleton;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Example of registering an {@link OauthApplication}: the application is issued a client identifier and a client
 * secret and it is saved to a database with Micronaut Data JDBC.
 */
class OauthApplicationRepositoryTest {

    private static final String SPEC_NAME = "OauthApplicationRepositoryTest";

    private static ApplicationContext context;
    private static OauthApplicationRepository repository;
    private static ClientIdGenerator clientIdGenerator;
    private static ClientSecretGenerator clientSecretGenerator;

    @BeforeAll
    static void setup() {
        context = ApplicationContext.run(Map.of(
            "spec.name", SPEC_NAME,
            "datasources.default.url", "jdbc:h2:mem:oauthApplications;DB_CLOSE_DELAY=-1",
            "datasources.default.driver-class-name", "org.h2.Driver",
            "datasources.default.username", "sa",
            "datasources.default.password", "",
            "datasources.default.dialect", "H2",
            "datasources.default.schema-generate", "CREATE_DROP"));
        repository = context.getBean(OauthApplicationRepository.class);
        clientIdGenerator = context.getBean(ClientIdGenerator.class);
        clientSecretGenerator = context.getBean(ClientSecretGenerator.class);
    }

    @AfterAll
    static void cleanup() {
        context.close();
    }

    @Test
    void savesAnOauthApplicationWithItsClientIdAndSecret() {
        OauthApplication application = new OauthApplication("Example",
            "https://client.example.com/icon.png",
            "https://client.example.com",
            "An example application",
            "https://client.example.com/privacy",
            List.of("https://client.example.com/callback", "https://client.example.com/other-callback"));

        String clientId = clientIdGenerator.generate();
        // the client secret is shown to the developer once; only its hash is saved
        String clientSecret = clientSecretGenerator.generate();
        repository.save(OauthApplicationEntity.of(clientId, sha256(clientSecret), application));

        OauthApplicationEntity saved = repository.findById(clientId).orElseThrow();
        assertEquals(clientId, saved.clientId());
        assertEquals(application, saved.toOauthApplication());

        assertNotEquals(clientSecret, saved.clientSecretHash());
        assertTrue(matches(clientSecret, saved.clientSecretHash()));
        assertFalse(matches(clientSecretGenerator.generate(), saved.clientSecretHash()));
    }

    @Test
    void savesAnOauthApplicationWithoutOptionalInformation() {
        OauthApplication application = new OauthApplication("Minimal", null, null, null, null, List.of());

        String clientId = clientIdGenerator.generate();
        repository.save(OauthApplicationEntity.of(clientId, sha256(clientSecretGenerator.generate()), application));

        assertEquals(application, repository.findById(clientId).orElseThrow().toOauthApplication());
    }

    @Test
    void everyApplicationIsIssuedItsOwnClientId() {
        long count = repository.count();
        OauthApplication application = new OauthApplication("Twice", null, null, null, null, List.of("https://client.example.com/callback"));

        repository.save(OauthApplicationEntity.of(clientIdGenerator.generate(), sha256(clientSecretGenerator.generate()), application));
        repository.save(OauthApplicationEntity.of(clientIdGenerator.generate(), sha256(clientSecretGenerator.generate()), application));

        assertEquals(count + 2, repository.count());
    }

    private static boolean matches(String clientSecret, String clientSecretHash) {
        return MessageDigest.isEqual(sha256(clientSecret).getBytes(StandardCharsets.UTF_8), clientSecretHash.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * A client secret is a 256-bit random value, not a user-chosen password, so a SHA-256 digest is enough to keep it
     * from being recovered from the database.
     */
    private static String sha256(String clientSecret) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(clientSecret.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class RandomClientIdGenerator implements ClientIdGenerator {
        private final SecureRandom secureRandom = new SecureRandom();

        @Override
        public String generate() {
            byte[] clientId = new byte[16];
            secureRandom.nextBytes(clientId);
            return HexFormat.of().formatHex(clientId);
        }
    }
}
