package io.micronaut.security.oauth2.endpoint.token.request.clientauth;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Factory;
import io.micronaut.context.annotation.Primary;
import io.micronaut.context.annotation.Requires;
import io.micronaut.context.annotation.Secondary;
import io.micronaut.context.exceptions.BeanInstantiationException;
import io.micronaut.context.exceptions.ConfigurationException;
import io.micronaut.context.exceptions.NonUniqueBeanException;
import io.micronaut.core.annotation.Order;
import io.micronaut.core.type.Argument;
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.MediaType;
import io.micronaut.http.annotation.Body;
import io.micronaut.http.annotation.Consumes;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Header;
import io.micronaut.http.annotation.Post;
import io.micronaut.inject.qualifiers.Qualifiers;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.oauth2.client.clientcredentials.ClientCredentialsClient;
import io.micronaut.security.oauth2.configuration.OauthClientConfiguration;
import io.micronaut.security.oauth2.configuration.endpoints.ClientAssertionConfiguration;
import io.micronaut.security.oauth2.configuration.endpoints.SecureEndpointConfiguration;
import io.micronaut.security.oauth2.endpoint.AuthenticationMethods;
import io.micronaut.security.oauth2.endpoint.DefaultSecureEndpoint;
import io.micronaut.security.oauth2.endpoint.SecureEndpoint;
import io.micronaut.security.oauth2.endpoint.token.request.DefaultTokenEndpointClient;
import io.micronaut.security.oauth2.endpoint.token.request.TokenEndpointClient;
import io.micronaut.security.oauth2.endpoint.token.request.context.AbstractTokenRequestContext;
import io.micronaut.security.oauth2.endpoint.token.request.context.ClientCredentialsTokenRequestContext;
import io.micronaut.security.oauth2.endpoint.token.request.context.TokenRequestContext;
import io.micronaut.security.oauth2.endpoint.token.response.TokenResponse;
import io.micronaut.security.authentication.UsernamePasswordCredentials;
import io.micronaut.security.oauth2.endpoint.token.request.context.OauthPasswordTokenRequestContext;
import io.micronaut.security.oauth2.grants.AuthorizationCodeGrant;
import io.micronaut.security.oauth2.grants.ClientCredentialsGrant;
import io.micronaut.security.oauth2.grants.PasswordGrant;
import io.micronaut.security.oauth2.grants.RefreshTokenGrant;
import io.micronaut.security.oauth2.grants.SecureGrant;
import io.micronaut.security.oauth2.grants.SecureGrantMap;
import io.micronaut.security.rules.SecurityRule;
import jakarta.inject.Named;
import jakarta.inject.Singleton;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.reactivestreams.Publisher;
import org.slf4j.LoggerFactory;
import reactor.core.publisher.Mono;

import java.math.BigInteger;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.Date;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.mock;

class PrivateKeyJwtAuthenticationTest {

    private static final String CLIENT = "jwt-client";
    private static final String CLIENT_ID = "client-id-fixture";
    private static final String PREFIX = "micronaut.security.oauth2.clients." + CLIENT + ".";
    private static final String ACCESS_TOKEN = "access-token-fixture-not-a-secret";
    private static final String REMOTE_ASSERTION = "header.payload.signature";
    private static final String ISSUER_IDENTIFIER = "https://issuer.example";
    private static final String OTHER_CLIENT = "other-client";
    private static final String OTHER_ASSERTION = "other.payload.signature";
    private static final String IMPLICIT_CLIENT = "acme";

    @Test
    void localSigningWithPkcs8EcKey() throws Exception {
        KeyPair keyPair = ecKeyPair("secp256r1");
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.put(PREFIX + "token.client-assertion.algorithm", "ES256");
            config.put(PREFIX + "token.client-assertion.key-id", "kid-fixture");
            config.put(PREFIX + "token.client-assertion.private-key", pem("PRIVATE KEY", keyPair.getPrivate().getEncoded()));
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                assertTokenResponse(ctx);
                CapturedRequest request = captured(authServer);
                assertPrivateKeyJwtRequest(request);

                SignedJWT jwt = SignedJWT.parse(request.form().get(SecureGrant.KEY_CLIENT_ASSERTION));
                assertEquals("ES256", jwt.getHeader().getAlgorithm().getName());
                assertEquals("kid-fixture", jwt.getHeader().getKeyID());
                assertEquals("client-authentication+jwt", jwt.getHeader().getType().getType());
                assertTrue(jwt.verify(new ECDSAVerifier((ECPublicKey) keyPair.getPublic())));
                JWTClaimsSet claims = jwt.getJWTClaimsSet();
                assertEquals(CLIENT_ID, claims.getIssuer());
                assertEquals(CLIENT_ID, claims.getSubject());
                assertEquals(List.of(ISSUER_IDENTIFIER), claims.getAudience());
                assertNotNull(claims.getJWTID());
                assertFalse(claims.getIssueTime().after(new Date()));
                assertEquals(60_000, claims.getExpirationTime().getTime() - claims.getIssueTime().getTime());
            }
        }
    }

    @Test
    void eachInvocationGeneratesANewClientAssertion() throws Exception {
        KeyPair keyPair = ecKeyPair("secp256r1");
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.put(PREFIX + "token.client-assertion.algorithm", "ES256");
            config.put(PREFIX + "token.client-assertion.private-key", pem("PRIVATE KEY", keyPair.getPrivate().getEncoded()));
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                LocalClientAssertionGenerator generator = ctx.getBean(LocalClientAssertionGenerator.class, Qualifiers.byName(CLIENT));
                String issuerIdentifier = "https://another-issuer.example";
                String firstAssertion = generator.generateAssertion(CLIENT_ID, issuerIdentifier);
                String secondAssertion = generator.generateAssertion(CLIENT_ID, issuerIdentifier);
                assertEquals(List.of(issuerIdentifier), SignedJWT.parse(firstAssertion).getJWTClaimsSet().getAudience());
                assertNotEquals(firstAssertion, secondAssertion);
                assertNotEquals(SignedJWT.parse(firstAssertion).getJWTClaimsSet().getJWTID(),
                    SignedJWT.parse(secondAssertion).getJWTClaimsSet().getJWTID());
            }
        }
    }

    @Test
    void localSigningWithPkcs8RsaKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair keyPair = generator.generateKeyPair();
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.put(PREFIX + "token.client-assertion.private-key", pem("PRIVATE KEY", keyPair.getPrivate().getEncoded()));
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                assertTokenResponse(ctx);
                CapturedRequest request = captured(authServer);
                assertPrivateKeyJwtRequest(request);

                SignedJWT jwt = SignedJWT.parse(request.form().get(SecureGrant.KEY_CLIENT_ASSERTION));
                assertEquals("RS256", jwt.getHeader().getAlgorithm().getName());
                assertTrue(jwt.verify(new RSASSAVerifier((RSAPublicKey) keyPair.getPublic())));
            }
        }
    }

    @Test
    void localSigningWithPkcs1RsaKeyFromFileAndConfiguredIssuerAndLifetime(@TempDir Path dir) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair keyPair = generator.generateKeyPair();
        Path keyFile = dir.resolve("client.pem");
        Files.writeString(keyFile, pem("RSA PRIVATE KEY", innerPrivateKey(keyPair.getPrivate().getEncoded())));
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.put(PREFIX + "token.client-assertion.private-key", "file:" + keyFile.toAbsolutePath());
            config.put(PREFIX + "token.client-assertion.lifetime", "30s");
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                assertTokenResponse(ctx);
                CapturedRequest request = captured(authServer);
                assertPrivateKeyJwtRequest(request);

                SignedJWT jwt = SignedJWT.parse(request.form().get(SecureGrant.KEY_CLIENT_ASSERTION));
                assertEquals("RS256", jwt.getHeader().getAlgorithm().getName());
                assertNull(jwt.getHeader().getKeyID());
                JWSVerifier verifier = new RSASSAVerifier((RSAPublicKey) keyPair.getPublic());
                assertTrue(jwt.verify(verifier));
                assertEquals(List.of(ISSUER_IDENTIFIER), jwt.getJWTClaimsSet().getAudience());
                assertEquals(Duration.ofSeconds(30).toMillis(),
                    jwt.getJWTClaimsSet().getExpirationTime().getTime() - jwt.getJWTClaimsSet().getIssueTime().getTime());
            }
        }
    }

    @ParameterizedTest
    @CsvSource({"secp256r1,ES256", "secp384r1,ES384", "secp521r1,ES512"})
    void localSigningWithSec1EcKey(String curve, String algorithm) throws Exception {
        KeyPair keyPair = ecKeyPair(curve);
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.put(PREFIX + "token.client-assertion.algorithm", algorithm);
            config.put(PREFIX + "token.client-assertion.private-key", pem("EC PRIVATE KEY", innerPrivateKey(keyPair.getPrivate().getEncoded())));
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                assertTokenResponse(ctx);
                CapturedRequest request = captured(authServer);
                assertPrivateKeyJwtRequest(request);
                SignedJWT jwt = SignedJWT.parse(request.form().get(SecureGrant.KEY_CLIENT_ASSERTION));
                assertEquals(algorithm, jwt.getHeader().getAlgorithm().getName());
                assertTrue(jwt.verify(new ECDSAVerifier((ECPublicKey) keyPair.getPublic())));
            }
        }
    }

    @Test
    void localSigningWithRsaPssAlgorithm() throws Exception {
        KeyPair keyPair = rsaKeyPair();
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.put(PREFIX + "token.client-assertion.algorithm", "PS256");
            config.put(PREFIX + "token.client-assertion.private-key", pem("PRIVATE KEY", keyPair.getPrivate().getEncoded()));
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                assertTokenResponse(ctx);
                SignedJWT jwt = SignedJWT.parse(captured(authServer).form().get(SecureGrant.KEY_CLIENT_ASSERTION));
                assertEquals("PS256", jwt.getHeader().getAlgorithm().getName());
                assertTrue(jwt.verify(new RSASSAVerifier((RSAPublicKey) keyPair.getPublic())));
            }
        }
    }

    @Test
    void remoteSigningUsesApplicationProvidedGenerator() {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.put("spec.name", "PrivateKeyJwtRemoteSigning");
            config.put(PREFIX + "token.client-assertion.remote-signing-enabled", true);
            config.put(PREFIX + "token.client-assertion.key-name", "remote-key");
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                OauthClientConfiguration clientConfiguration = ctx.getBean(OauthClientConfiguration.class, Qualifiers.byName(CLIENT));
                assertEquals("remote-key", clientConfiguration.getToken()
                    .orElseThrow()
                    .getClientAssertion()
                    .orElseThrow()
                    .getKeyName()
                    .orElseThrow());
                Collection<ClientAssertionGenerator> generators = ctx.getBeansOfType(ClientAssertionGenerator.class, Qualifiers.byName(CLIENT));
                assertEquals(1, generators.size());
                RemoteClientAssertionGenerator generator = assertInstanceOf(RemoteClientAssertionGenerator.class, generators.iterator().next());
                assertTokenResponse(ctx);
                CapturedRequest request = captured(authServer);
                assertPrivateKeyJwtRequest(request);
                assertEquals(REMOTE_ASSERTION, request.form().get(SecureGrant.KEY_CLIENT_ASSERTION));
                assertNotNull(generator.thread);
                assertNotEquals(Thread.currentThread(), generator.thread, "a blocking generator runs on the blocking executor");
            }
        }
    }

    @Test
    void openIdIssuerIsUsedAsAudience() throws Exception {
        KeyPair keyPair = ecKeyPair("secp256r1");
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.put(PREFIX + "openid.fetch-configuration", false);
            config.put(PREFIX + "openid.issuer", ISSUER_IDENTIFIER);
            config.put(PREFIX + "openid.token.url", tokenUrl(authServer));
            config.put(PREFIX + "openid.token.authentication-method", AuthenticationMethods.PRIVATE_KEY_JWT);
            config.put(PREFIX + "token.client-assertion.algorithm", "ES256");
            config.put(PREFIX + "token.client-assertion.private-key", pem("PRIVATE KEY", keyPair.getPrivate().getEncoded()));
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                assertTokenResponse(ctx);
                SignedJWT jwt = SignedJWT.parse(captured(authServer).form().get(SecureGrant.KEY_CLIENT_ASSERTION));
                assertEquals(List.of(ISSUER_IDENTIFIER), jwt.getJWTClaimsSet().getAudience());
                assertTrue(jwt.verify(new ECDSAVerifier((ECPublicKey) keyPair.getPublic())));
            }
        }
    }

    @Test
    void remoteSignerReceivesIssuerIdentifierRatherThanDiscoveryUrl() {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.remove(PREFIX + "token.client-assertion.audience");
            config.put("spec.name", "PrivateKeyJwtRemoteSigning");
            config.put(PREFIX + "token.client-assertion.remote-signing-enabled", true);
            config.put(PREFIX + "openid.fetch-configuration", false);
            config.put(PREFIX + "openid.issuer", "https://internal.example");
            config.put(PREFIX + "openid.issuer-identifier", ISSUER_IDENTIFIER);
            config.put(PREFIX + "openid.token.url", tokenUrl(authServer));
            config.put(PREFIX + "openid.token.authentication-method", AuthenticationMethods.PRIVATE_KEY_JWT);
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                assertTokenResponse(ctx);
                assertEquals(REMOTE_ASSERTION, captured(authServer).form().get(SecureGrant.KEY_CLIENT_ASSERTION));
            }
        }
    }

    @Test
    void missingIssuerFailsBeforeSendingRequest() {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.remove(PREFIX + "token.client-assertion.audience");
            config.put("spec.name", "PrivateKeyJwtRemoteSigning");
            config.put(PREFIX + "token.client-assertion.remote-signing-enabled", true);
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                ConfigurationException e = assertThrows(ConfigurationException.class, () -> assertTokenResponse(ctx));
                assertTrue(e.getMessage().contains("no issuer identifier is configured"));
                assertNull(authServer.getApplicationContext().getBean(TokenController.class).last());
            }
        }
    }

    @Test
    void blankIssuerFailsBeforeSendingRequest() {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.put(PREFIX + "token.client-assertion.audience", " ");
            config.put("spec.name", "PrivateKeyJwtRemoteSigning");
            config.put(PREFIX + "token.client-assertion.remote-signing-enabled", true);
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                ConfigurationException e = assertThrows(ConfigurationException.class, () -> assertTokenResponse(ctx));
                assertTrue(e.getMessage().contains("no issuer identifier is configured"));
                assertNull(authServer.getApplicationContext().getBean(TokenController.class).last());
            }
        }
    }

    @Test
    void audienceConflictingWithOpenIdIssuerFailsBeforeSendingRequest() {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.put("spec.name", "PrivateKeyJwtRemoteSigning");
            config.put(PREFIX + "token.client-assertion.remote-signing-enabled", true);
            config.put(PREFIX + "openid.fetch-configuration", false);
            config.put(PREFIX + "openid.issuer", ISSUER_IDENTIFIER + "/");
            config.put(PREFIX + "openid.token.url", tokenUrl(authServer));
            config.put(PREFIX + "openid.token.authentication-method", AuthenticationMethods.PRIVATE_KEY_JWT);
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                ConfigurationException e = assertThrows(ConfigurationException.class, () -> assertTokenResponse(ctx));
                assertTrue(e.getMessage().contains("token.client-assertion.audience [" + ISSUER_IDENTIFIER + "] differs from the OpenID issuer identifier [" + ISSUER_IDENTIFIER + "/]"), e.getMessage());
                assertNull(authServer.getApplicationContext().getBean(TokenController.class).last());
            }
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "   "})
    void localSigningWithoutPrivateKeyFails(String privateKey) {
        Map<String, Object> config = localSigningConfig("RS256", privateKey);
        ConfigurationException e = assertLocalSigningFails(config);
        assertTrue(e.getMessage().contains("no client-assertion.private-key is configured"));
    }

    @Test
    void invalidPrivateKeyFailsWithoutLeakingKeyMaterial() {
        String invalidKey = "-----BEGIN PRIVATE KEY-----\nbm90LWEta2V5LWZpeHR1cmU=\n-----END PRIVATE KEY-----";
        ConfigurationException e = assertLocalSigningFails(localSigningConfig("RS256", invalidKey));
        assertFalse(e.getMessage().contains("bm90LWEta2V5LWZpeHR1cmU"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"HS256", "RS999", "EdDSA"})
    void unsupportedSigningAlgorithmFailsWithConfigurationError(String algorithm) {
        ConfigurationException e = assertLocalSigningFails(localSigningConfig(algorithm, "unused"));
        assertTrue(e.getMessage().contains("Unsupported client assertion signing algorithm: " + algorithm));
    }

    @Test
    void ecKeyOfAnotherCurveFailsOnFirstUse() throws Exception {
        KeyPair keyPair = ecKeyPair("secp384r1");
        ConfigurationException e = assertLocalSigningFails(localSigningConfig("ES256", pem("PRIVATE KEY", keyPair.getPrivate().getEncoded())));
        assertTrue(e.getMessage().contains("The private key cannot sign with the ES256 algorithm"));
    }

    @Test
    void rsaKeyWithEcAlgorithmFailsOnFirstUse() throws Exception {
        KeyPair keyPair = rsaKeyPair();
        ConfigurationException e = assertLocalSigningFails(localSigningConfig("ES256", pem("RSA PRIVATE KEY", innerPrivateKey(keyPair.getPrivate().getEncoded()))));
        assertTrue(e.getMessage().contains("The ES256 algorithm requires an EC private key"));
    }

    @Test
    void ecKeyWithRsaAlgorithmFailsOnFirstUse() throws Exception {
        KeyPair keyPair = ecKeyPair("secp256r1");
        ConfigurationException e = assertLocalSigningFails(localSigningConfig("RS256", pem("EC PRIVATE KEY", innerPrivateKey(keyPair.getPrivate().getEncoded()))));
        assertTrue(e.getMessage().contains("The RS256 algorithm cannot sign with an EC private key"));
    }

    @Test
    void unsupportedPemFormatFails() {
        ConfigurationException e = assertLocalSigningFails(localSigningConfig("RS256", pem("ENCRYPTED PRIVATE KEY", new byte[] {1, 2, 3})));
        assertTrue(e.getMessage().contains("Unsupported PEM private key format"));
    }

    @Test
    void missingPrivateKeyResourceFails() {
        ConfigurationException e = assertLocalSigningFails(localSigningConfig("RS256", "classpath:missing-client-assertion-key.pem"));
        assertTrue(e.getMessage().contains("Private key resource not found: classpath:missing-client-assertion-key.pem"));
    }

    @ParameterizedTest
    @CsvSource({
        "31, Expected DER tag 0x30 but found 0x31",
        "30, Unexpected end of DER data",
        "3080, Unsupported DER length encoding",
        "30850101010101, Unsupported DER length encoding",
        "3003020501, Invalid DER length",
        "30060284ffffffff, Invalid DER length",
        "3003020102, Unsupported SEC1 EC private key version 2",
        "300402020100, Unsupported SEC1 EC private key version (invalid)",
        "300302010100, Unexpected data after the DER private key"
    })
    void malformedSec1KeyFails(String derHex, String expectedMessage) {
        ConfigurationException e = assertLocalSigningFails(localSigningConfig("ES256", pem("EC PRIVATE KEY", HexFormat.of().parseHex(derHex))));
        assertTrue(e.getMessage().contains(expectedMessage), e.getMessage());
    }

    @Test
    void privateKeyJwtWithoutClientAssertionConfigurationCreatesNoGenerator() {
        Map<String, Object> config = new HashMap<>();
        config.put(PREFIX + "client-id", CLIENT_ID);
        config.put(PREFIX + "token.url", "https://idp.example/token");
        config.put(PREFIX + "token.authentication-method", AuthenticationMethods.PRIVATE_KEY_JWT);
        try (ApplicationContext ctx = ApplicationContext.run(config)) {
            assertTrue(ctx.findBean(LocalClientAssertionGenerator.class, Qualifiers.byName(CLIENT)).isEmpty());
        }
    }

    @Test
    void clientSecretBasicIsNotAffected() {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = new HashMap<>();
            config.put(PREFIX + "client-id", CLIENT_ID);
            config.put(PREFIX + "client-secret", "client-secret-fixture-not-a-secret");
            config.put(PREFIX + "grant-type", "client_credentials");
            config.put(PREFIX + "token.url", tokenUrl(authServer));
            config.put(PREFIX + "token.client-assertion.private-key", "ignored");
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                assertTrue(ctx.findBean(LocalClientAssertionGenerator.class, Qualifiers.byName(CLIENT)).isEmpty());
                List<String> warnings = warnings(() -> {
                    assertTokenResponse(ctx);
                    assertForcedTokenResponse(ctx);
                });
                assertEquals(1, warnings.size(), "warned once per client: " + warnings);
                assertTrue(warnings.getFirst().contains("configures " + PREFIX + "token.client-assertion, but its token endpoint supports only [client_secret_basic], so no client assertion is sent"), warnings.getFirst());
                assertTrue(warnings.getFirst().contains("Set " + PREFIX + "token.authentication-method (OAuth 2.0) or " + PREFIX + "openid.token.authentication-method (OpenID Connect) to private_key_jwt"), warnings.getFirst());
                CapturedRequest request = captured(authServer);
                assertNotNull(request.authorization());
                assertTrue(request.authorization().startsWith("Basic "));
                assertFalse(request.form().containsKey(SecureGrant.KEY_CLIENT_ASSERTION));
                assertFalse(request.form().containsKey(SecureGrant.KEY_CLIENT_ASSERTION_TYPE));
            }
        }
    }

    @Test
    void discoveredPrivateKeyJwtSupportWithoutGeneratorKeepsClientSecretBasic() {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = new HashMap<>();
            config.put(PREFIX + "client-id", CLIENT_ID);
            config.put(PREFIX + "client-secret", "client-secret-fixture-not-a-secret");
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                OauthClientConfiguration clientConfiguration = ctx.getBean(OauthClientConfiguration.class, Qualifiers.byName(CLIENT));
                ClientCredentialsTokenRequestContext requestContext = new ClientCredentialsTokenRequestContext("read",
                    new DefaultSecureEndpoint(tokenUrl(authServer), Set.of(AuthenticationMethods.PRIVATE_KEY_JWT, AuthenticationMethods.CLIENT_SECRET_BASIC)),
                    clientConfiguration);
                TokenResponse response = Mono.from(ctx.getBean(TokenEndpointClient.class).sendRequest(requestContext)).block();
                assertNotNull(response);
                CapturedRequest request = captured(authServer);
                assertNotNull(request.authorization());
                assertTrue(request.authorization().startsWith("Basic "));
                assertFalse(request.form().containsKey(SecureGrant.KEY_CLIENT_ASSERTION));
            }
        }
    }

    @Test
    void endpointWithoutSupportedClientAuthenticationSendsOnlyTheClientId() {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = new HashMap<>();
            config.put(PREFIX + "client-id", CLIENT_ID);
            config.put(PREFIX + "client-secret", "client-secret-fixture-not-a-secret");
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                OauthClientConfiguration clientConfiguration = ctx.getBean(OauthClientConfiguration.class, Qualifiers.byName(CLIENT));
                ClientCredentialsTokenRequestContext requestContext = new ClientCredentialsTokenRequestContext("read",
                    new DefaultSecureEndpoint(tokenUrl(authServer), Set.of(AuthenticationMethods.NONE)),
                    clientConfiguration);
                assertNotNull(Mono.from(ctx.getBean(TokenEndpointClient.class).sendRequest(requestContext)).block());
                CapturedRequest request = captured(authServer);
                assertNull(request.authorization());
                assertEquals(CLIENT_ID, request.form().get(SecureGrant.KEY_CLIENT_ID));
                assertFalse(request.form().containsKey(SecureGrant.KEY_CLIENT_SECRET));
                assertFalse(request.form().containsKey(SecureGrant.KEY_CLIENT_ASSERTION));
            }
        }
    }

    @Test
    void remoteSigningWithoutGeneratorFailsAsAnErrorSignalBeforeSendingRequest() {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.put(PREFIX + "token.client-assertion.remote-signing-enabled", true);
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                assertTrue(ctx.getBeansOfType(ClientAssertionGenerator.class, Qualifiers.byName(CLIENT)).isEmpty());
                OauthClientConfiguration clientConfiguration = ctx.getBean(OauthClientConfiguration.class, Qualifiers.byName(CLIENT));
                ClientCredentialsTokenRequestContext requestContext = new ClientCredentialsTokenRequestContext("read",
                    clientConfiguration.getTokenEndpoint(), clientConfiguration);
                Publisher<TokenResponse> response = assertDoesNotThrow(() -> ctx.getBean(TokenEndpointClient.class).sendRequest(requestContext));
                ConfigurationException e = assertThrows(ConfigurationException.class, () -> Mono.from(response).block());
                assertTrue(e.getMessage().contains(PREFIX + "token.client-assertion.remote-signing-enabled, but no ClientAssertionGenerator or ReactiveClientAssertionGenerator bean annotated @Named(\"jwt-client\") exists"), e.getMessage());
                assertNull(authServer.getApplicationContext().getBean(TokenController.class).last());
            }
        }
    }

    @Test
    void invalidLocalPrivateKeyFailsTheTokenRequestAsAnErrorSignal() {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.put(PREFIX + "token.client-assertion.private-key", "-----BEGIN PRIVATE KEY-----\nbm90LWEta2V5LWZpeHR1cmU=\n-----END PRIVATE KEY-----");
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                ClientCredentialsClient client = ctx.getBean(ClientCredentialsClient.class, Qualifiers.byName(CLIENT));
                Publisher<TokenResponse> response = assertDoesNotThrow(() -> client.requestToken());
                BeanInstantiationException e = assertThrows(BeanInstantiationException.class, () -> Mono.from(response).block());
                assertNotNull(configurationException(e));
                assertNull(authServer.getApplicationContext().getBean(TokenController.class).last());
            }
        }
    }

    @Test
    void generatorCreationFailureIsAnErrorSignal() {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.put("spec.name", "PrivateKeyJwtFailingSigning");
            config.put(PREFIX + "token.client-assertion.remote-signing-enabled", true);
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                OauthClientConfiguration clientConfiguration = ctx.getBean(OauthClientConfiguration.class, Qualifiers.byName(CLIENT));
                ClientCredentialsTokenRequestContext requestContext = new ClientCredentialsTokenRequestContext("read",
                    clientConfiguration.getTokenEndpoint(), clientConfiguration);
                Publisher<TokenResponse> response = assertDoesNotThrow(() -> ctx.getBean(TokenEndpointClient.class).sendRequest(requestContext));
                BeanInstantiationException e = assertThrows(BeanInstantiationException.class, () -> Mono.from(response).block());
                assertTrue(e.getMessage().contains("KMS client unavailable"), e.getMessage());
                assertNull(authServer.getApplicationContext().getBean(TokenController.class).last());
            }
        }
    }

    @Test
    void namedOpenIdGeneratorSignsWithoutAClientAssertionBlock() {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = openIdConfig(authServer);
            config.put("spec.name", "PrivateKeyJwtRemoteSigning");
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                assertTokenResponse(ctx);
                CapturedRequest request = captured(authServer);
                assertPrivateKeyJwtRequest(request);
                assertEquals(REMOTE_ASSERTION, request.form().get(SecureGrant.KEY_CLIENT_ASSERTION));
            }
        }
    }

    @Test
    void discoveryOnlyPrivateKeyJwtWithoutGeneratorWarnsOnce() {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = Map.of(PREFIX + "client-id", CLIENT_ID);
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                OauthClientConfiguration client = ctx.getBean(OauthClientConfiguration.class, Qualifiers.byName(CLIENT));
                var endpoint = new DefaultSecureEndpoint(tokenUrl(authServer), Set.of(AuthenticationMethods.PRIVATE_KEY_JWT));
                var context = new ClientCredentialsTokenRequestContext("read", endpoint, client);
                var response = Mono.from(ctx.getBean(TokenEndpointClient.class).sendRequest(context));
                List<String> warnings = warnings(() -> {
                    assertNotNull(response.block());
                    assertNotNull(response.block());
                });
                assertEquals(1, warnings.size());
                assertTrue(warnings.getFirst().contains("no client assertion is configured"));
                CapturedRequest request = captured(authServer);
                assertEquals(CLIENT_ID, request.form().get(SecureGrant.KEY_CLIENT_ID));
                assertFalse(request.form().containsKey(SecureGrant.KEY_CLIENT_ASSERTION));
                assertNull(request.authorization());
            }
        }
    }

    @Test
    void explicitlySelectedPrivateKeyJwtRequiresAGenerator() {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.remove(PREFIX + "token.client-assertion.audience");
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                ConfigurationException e = assertThrows(ConfigurationException.class, () -> assertTokenResponse(ctx));
                assertTrue(e.getMessage().contains("requires private_key_jwt but has no client assertion generator"));
                assertNull(authServer.getApplicationContext().getBean(TokenController.class).last());
            }
        }
    }

    @Test
    void localSigningWithoutLocalSignerFailsBeforeSendingRequest() throws Exception {
        KeyPair keyPair = ecKeyPair("secp256r1");
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = openIdConfig(authServer);
            config.put(PREFIX + "token.client-assertion.algorithm", "ES256");
            config.put(PREFIX + "token.client-assertion.private-key", pem("PRIVATE KEY", keyPair.getPrivate().getEncoded()));
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                ConfigurationException e = assertThrows(ConfigurationException.class, () -> assertTokenResponse(ctx));
                assertTrue(e.getMessage().contains("token.client-assertion for local signing, but the local signer is not available: set "
                    + PREFIX + "token.authentication-method to private_key_jwt"), e.getMessage());
                assertNull(authServer.getApplicationContext().getBean(TokenController.class).last());
            }
        }
    }

    @Test
    void openIdClientAsDocumentedInTheGuide() throws Exception {
        KeyPair keyPair = ecKeyPair("secp256r1");
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = openIdConfig(authServer);
            config.put(PREFIX + "token.authentication-method", AuthenticationMethods.PRIVATE_KEY_JWT);
            config.put(PREFIX + "token.client-assertion.algorithm", "ES256");
            config.put(PREFIX + "token.client-assertion.key-id", "kid-fixture");
            config.put(PREFIX + "token.client-assertion.private-key", pem("PRIVATE KEY", keyPair.getPrivate().getEncoded()));
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                assertTokenResponse(ctx);
                CapturedRequest request = captured(authServer);
                assertPrivateKeyJwtRequest(request);
                SignedJWT jwt = SignedJWT.parse(request.form().get(SecureGrant.KEY_CLIENT_ASSERTION));
                assertEquals(List.of(ISSUER_IDENTIFIER), jwt.getJWTClaimsSet().getAudience());
                assertTrue(jwt.verify(new ECDSAVerifier((ECPublicKey) keyPair.getPublic())));
            }
        }
    }

    /**
     * An OpenID Connect client without token.* properties. The discovery document is replaced by openid.* properties.
     */
    private static Map<String, Object> openIdConfig(EmbeddedServer authServer) {
        Map<String, Object> config = new HashMap<>();
        config.put(PREFIX + "client-id", CLIENT_ID);
        config.put(PREFIX + "grant-type", "client_credentials");
        config.put(PREFIX + "openid.fetch-configuration", false);
        config.put(PREFIX + "openid.issuer", ISSUER_IDENTIFIER);
        config.put(PREFIX + "openid.token.url", tokenUrl(authServer));
        config.put(PREFIX + "openid.token.authentication-method", AuthenticationMethods.PRIVATE_KEY_JWT);
        return config;
    }

    private static List<String> warnings(Runnable action) {
        Logger logger = (Logger) LoggerFactory.getLogger(DefaultTokenEndpointClient.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            action.run();
        } finally {
            logger.detachAppender(appender);
        }
        return appender.list.stream()
            .filter(event -> event.getLevel() == Level.WARN)
            .map(ILoggingEvent::getFormattedMessage)
            .toList();
    }

    @Test
    void customSecureGrantWithoutFormParametersFailsBeforeSendingRequest() {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.put("spec.name", "PrivateKeyJwtRemoteSigning");
            config.put(PREFIX + "token.client-assertion.remote-signing-enabled", true);
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                OauthClientConfiguration clientConfiguration = ctx.getBean(OauthClientConfiguration.class, Qualifiers.byName(CLIENT));
                var requestContext = formContext(clientConfiguration, mock(SecureGrant.class));
                IllegalStateException e = assertThrows(IllegalStateException.class,
                    () -> Mono.from(ctx.getBean(TokenEndpointClient.class).sendRequest(requestContext)).block());
                assertTrue(e.getMessage().contains("requires a token request body implementing AsMap"));
                assertNull(authServer.getApplicationContext().getBean(TokenController.class).last());
            }
        }
    }

    @Test
    void lifetimeMustBeAtLeastOneSecondAndAtMostFiveMinutes() throws Exception {
        KeyPair keyPair = ecKeyPair("secp256r1");
        for (String lifetime : List.of("0s", "-1s", "1ns", "999ms", "301s", "1h")) {
            Map<String, Object> config = localSigningConfig("ES256", pem("PRIVATE KEY", keyPair.getPrivate().getEncoded()));
            config.put(PREFIX + "token.client-assertion.lifetime", lifetime);
            ConfigurationException e = assertLocalSigningFails(config);
            assertTrue(e.getMessage().contains("client-assertion.lifetime must be at least 1 second and at most 5 minutes"), lifetime);
        }
    }

    @Test
    void lifetimeOfOneSecondIsAccepted() throws Exception {
        KeyPair keyPair = ecKeyPair("secp256r1");
        Map<String, Object> config = localSigningConfig("ES256", pem("PRIVATE KEY", keyPair.getPrivate().getEncoded()));
        config.put(PREFIX + "token.client-assertion.lifetime", "1s");
        try (ApplicationContext ctx = ApplicationContext.run(config)) {
            LocalClientAssertionGenerator generator = ctx.getBean(LocalClientAssertionGenerator.class, Qualifiers.byName(CLIENT));
            SignedJWT jwt = SignedJWT.parse(generator.generateAssertion(CLIENT_ID, ISSUER_IDENTIFIER));
            JWTClaimsSet claims = jwt.getJWTClaimsSet();
            assertEquals(1_000, claims.getExpirationTime().getTime() - claims.getIssueTime().getTime());
        }
    }

    @ParameterizedTest
    @CsvSource({"secp256r1,ES384", "secp384r1,ES256", "secp384r1,ES512"})
    void sec1KeyOfAnotherCurveFailsOnFirstUse(String curve, String algorithm) throws Exception {
        KeyPair keyPair = ecKeyPair(curve);
        ConfigurationException e = assertLocalSigningFails(localSigningConfig(algorithm, pem("EC PRIVATE KEY", innerPrivateKey(keyPair.getPrivate().getEncoded()))));
        assertTrue(e.getMessage().contains("The EC private key does not belong to the curve of the " + algorithm + " algorithm"), e.getMessage());
    }

    @Test
    void sec1KeyWhoseCurveParametersNameAnotherCurveFailsOnFirstUse() throws Exception {
        KeyPair keyPair = ecKeyPair("secp256r1");
        ConfigurationException e = assertLocalSigningFails(localSigningConfig("ES256K", pem("EC PRIVATE KEY", sec1WithCurve(keyPair, P256_OID))));
        assertTrue(e.getMessage().contains("The EC private key is on the curve 1.2.840.10045.3.1.7, but the ES256K algorithm signs on secp256k1"), e.getMessage());
    }

    @Test
    void sec1KeyWithMatchingCurveParametersSigns() throws Exception {
        KeyPair keyPair = ecKeyPair("secp256r1");
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.put(PREFIX + "token.client-assertion.algorithm", "ES256");
            config.put(PREFIX + "token.client-assertion.private-key", pem("EC PRIVATE KEY", sec1WithCurve(keyPair, P256_OID)));
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                assertTokenResponse(ctx);
                SignedJWT jwt = SignedJWT.parse(captured(authServer).form().get(SecureGrant.KEY_CLIENT_ASSERTION));
                assertTrue(jwt.verify(new ECDSAVerifier((ECPublicKey) keyPair.getPublic())));
            }
        }
    }

    @Test
    void multiPrimePkcs1KeyVersionFailsOnFirstUse() throws Exception {
        byte[] der = innerPrivateKey(rsaKeyPair().getPrivate().getEncoded());
        // SEQUENCE header with a two-byte length, then INTEGER 0: the version byte is at index 6
        assertEquals(0, der[6]);
        der[6] = 1;
        ConfigurationException e = assertLocalSigningFails(localSigningConfig("RS256", pem("RSA PRIVATE KEY", der)));
        assertTrue(e.getMessage().contains("Unsupported PKCS#1 RSA private key version 1: only two-prime keys are supported"), e.getMessage());
    }

    @Test
    void pkcs1KeyWithTrailingDataFailsOnFirstUse() throws Exception {
        byte[] der = innerPrivateKey(rsaKeyPair().getPrivate().getEncoded());
        ConfigurationException e = assertLocalSigningFails(localSigningConfig("RS256", pem("RSA PRIVATE KEY", Arrays.copyOf(der, der.length + 1))));
        assertTrue(e.getMessage().contains("Unexpected data after the DER private key"), e.getMessage());
    }

    @Test
    void pkcs1KeyWithExtraFieldsInsideTheSequenceFailsOnFirstUse() throws Exception {
        byte[] der = innerPrivateKey(rsaKeyPair().getPrivate().getEncoded());
        // grow the two-byte SEQUENCE length by the three bytes of an extra INTEGER 0
        int length = ((der[2] & 0xFF) << 8 | (der[3] & 0xFF)) + 3;
        byte[] extended = Arrays.copyOf(der, der.length + 3);
        extended[2] = (byte) (length >> 8);
        extended[3] = (byte) length;
        extended[der.length] = 0x02;
        extended[der.length + 1] = 0x01;
        extended[der.length + 2] = 0x00;
        ConfigurationException e = assertLocalSigningFails(localSigningConfig("RS256", pem("RSA PRIVATE KEY", extended)));
        assertTrue(e.getMessage().contains("Unexpected data in the PKCS#1 RSA private key"), e.getMessage());
    }

    @Test
    void pemWithTwoKeysFailsOnFirstUse() throws Exception {
        String key = pem("PRIVATE KEY", ecKeyPair("secp256r1").getPrivate().getEncoded());
        ConfigurationException e = assertLocalSigningFails(localSigningConfig("ES256", key + key));
        assertTrue(e.getMessage().contains("The private key must contain a single PEM-encoded key"), e.getMessage());
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void explicitPrivateKeyJwtDoesNotFallBackToTheClientSecret(boolean localSigning) throws Exception {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = openIdConfig(authServer);
            // as if the discovery document did not list private_key_jwt
            config.put(PREFIX + "openid.token.authentication-method", AuthenticationMethods.CLIENT_SECRET_BASIC);
            config.put(PREFIX + "client-secret", "client-secret-fixture-not-a-secret");
            config.put(PREFIX + "token.authentication-method", AuthenticationMethods.PRIVATE_KEY_JWT);
            if (localSigning) {
                config.put(PREFIX + "token.client-assertion.algorithm", "ES256");
                config.put(PREFIX + "token.client-assertion.private-key", pem("PRIVATE KEY", ecKeyPair("secp256r1").getPrivate().getEncoded()));
            } else {
                config.put("spec.name", "PrivateKeyJwtApplicationSigning");
            }
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                ConfigurationException e = assertThrows(ConfigurationException.class, () -> assertTokenResponse(ctx));
                assertTrue(e.getMessage().contains("is configured for private_key_jwt, but its token endpoint supports only [client_secret_basic]"), e.getMessage());
                assertTrue(e.getMessage().contains("refusing to fall back to another client authentication method"), e.getMessage());
                assertNull(authServer.getApplicationContext().getBean(TokenController.class).last());
            }
        }
    }

    @Test
    void remoteSigningDoesNotFallBackToTheClientSecret() {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.remove(PREFIX + "token.authentication-method");
            config.put("spec.name", "PrivateKeyJwtRemoteSigning");
            config.put(PREFIX + "client-secret", "client-secret-fixture-not-a-secret");
            config.put(PREFIX + "token.client-assertion.remote-signing-enabled", true);
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                ConfigurationException e = assertThrows(ConfigurationException.class, () -> assertTokenResponse(ctx));
                assertTrue(e.getMessage().contains("is configured for private_key_jwt, but its token endpoint supports only [client_secret_basic]"), e.getMessage());
                assertNull(authServer.getApplicationContext().getBean(TokenController.class).last());
            }
        }
    }

    @Test
    void localSignerIsNotCreatedOnTheSubscribingThread() throws Exception {
        KeyPair keyPair = ecKeyPair("secp256r1");
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.put(PREFIX + "token.client-assertion.algorithm", "ES256");
            config.put(PREFIX + "token.client-assertion.private-key", pem("PRIVATE KEY", keyPair.getPrivate().getEncoded()));
            Logger logger = (Logger) LoggerFactory.getLogger(DefaultClientAssertionGeneratorFactory.class);
            Level level = logger.getLevel();
            ListAppender<ILoggingEvent> appender = new ListAppender<>();
            appender.start();
            logger.setLevel(Level.DEBUG);
            logger.addAppender(appender);
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                assertTokenResponse(ctx);
            } finally {
                logger.detachAppender(appender);
                logger.setLevel(level);
            }
            List<ILoggingEvent> created = appender.list.stream()
                .filter(event -> event.getFormattedMessage().startsWith("Created a ClientAssertionGenerator"))
                .toList();
            assertEquals(1, created.size());
            assertNotEquals(Thread.currentThread().getName(), created.getFirst().getThreadName());
        }
    }

    @Test
    void blockingApplicationSignerIsNotCreatedOnTheSubscribingThread() {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.put("spec.name", "PrivateKeyJwtBlockingSignerConstruction");
            config.put(PREFIX + "token.client-assertion.remote-signing-enabled", true);
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                assertTokenResponse(ctx);
                assertEquals(REMOTE_ASSERTION, captured(authServer).form().get(SecureGrant.KEY_CLIENT_ASSERTION));
                ConstructionThreadClientAssertionGenerator generator = ctx.getBean(ConstructionThreadClientAssertionGenerator.class, Qualifiers.byName(CLIENT));
                assertNotEquals(Thread.currentThread(), generator.constructionThread, "a blocking generator is created on the blocking executor");
            }
        }
    }

    @Test
    void sec1KeyOutsideTheCurveOrderFailsOnFirstUse() {
        // SEQUENCE { INTEGER 1, OCTET STRING of 32 zero bytes }: right length for P-256, but the scalar 0 is not a key
        byte[] der = new byte[39];
        System.arraycopy(new byte[] {0x30, 0x25, 0x02, 0x01, 0x01, 0x04, 0x20}, 0, der, 0, 7);
        ConfigurationException e = assertLocalSigningFails(localSigningConfig("ES256", pem("EC PRIVATE KEY", der)));
        assertTrue(e.getMessage().contains("The EC private key does not belong to the curve of the ES256 algorithm"), e.getMessage());
    }

    @Test
    void reactiveApplicationGeneratorSendsItsAssertion() {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.put("spec.name", "PrivateKeyJwtReactiveSigning");
            config.put(PREFIX + "token.client-assertion.remote-signing-enabled", true);
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                assertTrue(ctx.getBeansOfType(ClientAssertionGenerator.class, Qualifiers.byName(CLIENT)).isEmpty());
                assertTokenResponse(ctx);
                CapturedRequest request = captured(authServer);
                assertPrivateKeyJwtRequest(request);
                assertEquals(REMOTE_ASSERTION, request.form().get(SecureGrant.KEY_CLIENT_ASSERTION));
            }
        }
    }

    @Test
    void blockingAndReactiveGeneratorsOfOneClientFailBeforeSendingRequest() {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.put("spec.name", "PrivateKeyJwtBothSigning");
            config.put(PREFIX + "token.client-assertion.remote-signing-enabled", true);
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                ConfigurationException e = assertThrows(ConfigurationException.class, () -> assertTokenResponse(ctx));
                assertTrue(e.getMessage().contains("OAuth client 'jwt-client' has both a ClientAssertionGenerator ("
                    + BlockingOfBothClientAssertionGenerator.class.getName() + ") and a ReactiveClientAssertionGenerator ("
                    + ReactiveOfBothClientAssertionGenerator.class.getName() + ")"), e.getMessage());
                assertNull(authServer.getApplicationContext().getBean(TokenController.class).last());
            }
        }
    }

    @ParameterizedTest
    @CsvSource({
        "PrivateKeyJwtTwoReactiveSigning, ReactiveClientAssertionGenerator",
        "PrivateKeyJwtTwoBlockingSigning, ClientAssertionGenerator"
    })
    void twoGeneratorsOfTheSameTypeFailBeforeSendingRequest(String specName, String type) {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.put("spec.name", specName);
            config.put(PREFIX + "token.client-assertion.remote-signing-enabled", true);
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                NonUniqueBeanException e = assertThrows(NonUniqueBeanException.class, () -> assertTokenResponse(ctx));
                if (type.equals("ClientAssertionGenerator")) {
                    assertTrue(e.getMessage().contains(FirstBlockingClientAssertionGenerator.class.getSimpleName()), e.getMessage());
                    assertTrue(e.getMessage().contains(SecondBlockingClientAssertionGenerator.class.getSimpleName()), e.getMessage());
                } else {
                    assertTrue(e.getMessage().contains(FirstReactiveClientAssertionGenerator.class.getSimpleName()), e.getMessage());
                    assertTrue(e.getMessage().contains(SecondReactiveClientAssertionGenerator.class.getSimpleName()), e.getMessage());
                }
                assertNull(authServer.getApplicationContext().getBean(TokenController.class).last());
            }
        }
    }

    @Test
    void generatorsNamedForDifferentClientsAreNotAmbiguous() {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.putAll(privateKeyJwtConfig(authServer, OTHER_CLIENT));
            config.put("spec.name", "PrivateKeyJwtPerClientSigning");
            config.put(PREFIX + "token.client-assertion.remote-signing-enabled", true);
            config.put(prefix(OTHER_CLIENT) + "token.client-assertion.remote-signing-enabled", true);
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                assertTokenResponse(ctx);
                assertEquals(REMOTE_ASSERTION, captured(authServer).form().get(SecureGrant.KEY_CLIENT_ASSERTION));
                TokenResponse response = Mono.from(ctx.getBean(ClientCredentialsClient.class, Qualifiers.byName(OTHER_CLIENT)).requestToken()).block();
                assertNotNull(response);
                assertEquals(OTHER_ASSERTION, captured(authServer).form().get(SecureGrant.KEY_CLIENT_ASSERTION));
            }
        }
    }

    @Test
    void twoFactoryGeneratorsOfOneClientFailBeforeSendingRequest() {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.put("spec.name", "PrivateKeyJwtTwoFactorySigning");
            config.put(PREFIX + "token.client-assertion.remote-signing-enabled", true);
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                NonUniqueBeanException e = assertThrows(NonUniqueBeanException.class, () -> assertTokenResponse(ctx));
                assertTrue(e.getMessage().contains("ReactiveClientAssertionGenerator, ReactiveClientAssertionGenerator"), e.getMessage());
                assertNull(authServer.getApplicationContext().getBean(TokenController.class).last());
            }
        }
    }

    /**
     * A bean without {@code @Named} matches a client whose name, followed by the generator type, is its simple class
     * name, and {@code @Named} values match regardless of case, so both beans below are candidates of the client.
     */
    @Test
    void implicitlyNamedAndDifferentlyCasedGeneratorsOfOneClientAreAmbiguous() {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer, IMPLICIT_CLIENT);
            config.put("spec.name", "PrivateKeyJwtImplicitNameSigning");
            config.put(prefix(IMPLICIT_CLIENT) + "token.client-assertion.remote-signing-enabled", true);
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                ClientCredentialsClient client = ctx.getBean(ClientCredentialsClient.class, Qualifiers.byName(IMPLICIT_CLIENT));
                NonUniqueBeanException e = assertThrows(NonUniqueBeanException.class, () -> Mono.from(client.requestToken()).block());
                assertTrue(e.getMessage().contains(AcmeReactiveClientAssertionGenerator.class.getSimpleName()), e.getMessage());
                assertTrue(e.getMessage().contains(UpperCaseNamedClientAssertionGenerator.class.getSimpleName()), e.getMessage());
                assertNull(authServer.getApplicationContext().getBean(TokenController.class).last());
            }
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"PrivateKeyJwtPrimaryBlockingSigning", "PrivateKeyJwtPrimaryReactiveSigning", "PrivateKeyJwtSecondarySigning", "PrivateKeyJwtOrderedSigning"})
    void preferredGeneratorIsChosenAmongSeveralOfTheSameType(String specName) {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.put("spec.name", specName);
            config.put(PREFIX + "token.client-assertion.remote-signing-enabled", true);
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                assertTokenResponse(ctx);
                assertEquals(REMOTE_ASSERTION, captured(authServer).form().get(SecureGrant.KEY_CLIENT_ASSERTION));
            }
        }
    }

    @Test
    void twoPrimaryGeneratorsOfTheSameTypeFailBeforeSendingRequest() {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.put("spec.name", "PrivateKeyJwtTwoPrimarySigning");
            config.put(PREFIX + "token.client-assertion.remote-signing-enabled", true);
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                NonUniqueBeanException e = assertThrows(NonUniqueBeanException.class, () -> assertTokenResponse(ctx));
                assertTrue(e.getMessage().contains(FirstPrimaryClientAssertionGenerator.class.getSimpleName()), e.getMessage());
                assertTrue(e.getMessage().contains(SecondPrimaryClientAssertionGenerator.class.getSimpleName()), e.getMessage());
                assertFalse(e.getMessage().contains(NonPrimaryOfTwoPrimaryClientAssertionGenerator.class.getSimpleName()), e.getMessage());
                assertNull(authServer.getApplicationContext().getBean(TokenController.class).last());
            }
        }
    }

    @Test
    void primaryDoesNotResolveABlockingAndAReactiveGenerator() {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.put("spec.name", "PrivateKeyJwtPrimaryBothSigning");
            config.put(PREFIX + "token.client-assertion.remote-signing-enabled", true);
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                ConfigurationException e = assertThrows(ConfigurationException.class, () -> assertTokenResponse(ctx));
                assertTrue(e.getMessage().contains("has both a ClientAssertionGenerator"), e.getMessage());
                assertNull(authServer.getApplicationContext().getBean(TokenController.class).last());
            }
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"PrivateKeyJwtNullSigning", "PrivateKeyJwtBlankSigning"})
    void nullOrBlankAssertionOfABlockingGeneratorFailsBeforeSendingRequest(String specName) {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.put("spec.name", specName);
            config.put(PREFIX + "token.client-assertion.remote-signing-enabled", true);
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                IllegalStateException e = assertThrows(IllegalStateException.class, () -> assertTokenResponse(ctx));
                assertTrue(e.getMessage().contains("No client assertion generated for OAuth client 'jwt-client'"), e.getMessage());
                assertNull(authServer.getApplicationContext().getBean(TokenController.class).last());
            }
        }
    }

    @Test
    void emptyClientAssertionFailsBeforeSendingRequest() {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.put("spec.name", "PrivateKeyJwtEmptySigning");
            config.put(PREFIX + "token.client-assertion.remote-signing-enabled", true);
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                IllegalStateException e = assertThrows(IllegalStateException.class, () -> assertTokenResponse(ctx));
                assertTrue(e.getMessage().contains("No client assertion generated"));
                assertNull(authServer.getApplicationContext().getBean(TokenController.class).last());
            }
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"PrivateKeyJwtApplicationSigning", "PrivateKeyJwtPrimarySigning", "PrivateKeyJwtFactorySigning"})
    void localSigningIsUsedWhenRemoteSigningIsDisabledEvenIfTheApplicationProvidesAGenerator(String specName) throws Exception {
        KeyPair keyPair = ecKeyPair("secp256r1");
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.put("spec.name", specName);
            config.put(PREFIX + "token.client-assertion.algorithm", "ES256");
            config.put(PREFIX + "token.client-assertion.private-key", pem("PRIVATE KEY", keyPair.getPrivate().getEncoded()));
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                assertTrue(ctx.findBean(LocalClientAssertionGenerator.class, Qualifiers.byName(CLIENT)).isPresent());
                // the local signer is not exposed as a ClientAssertionGenerator, so only the application generator is found
                assertEquals(1, ctx.getBeansOfType(ClientAssertionGenerator.class, Qualifiers.byName(CLIENT)).size()
                    + ctx.getBeansOfType(ReactiveClientAssertionGenerator.class, Qualifiers.byName(CLIENT)).size());
                List<String> warnings = warnings(() -> {
                    assertTokenResponse(ctx);
                    assertForcedTokenResponse(ctx);
                });
                assertEquals(1, warnings.size(), "warned once per client: " + warnings);
                assertTrue(warnings.getFirst().startsWith("Ignoring client assertion generator "), warnings.getFirst());
                assertTrue(warnings.getFirst().contains(PREFIX + "token.client-assertion.remote-signing-enabled is false"), warnings.getFirst());
                CapturedRequest request = captured(authServer);
                assertPrivateKeyJwtRequest(request);
                SignedJWT jwt = SignedJWT.parse(request.form().get(SecureGrant.KEY_CLIENT_ASSERTION));
                assertTrue(jwt.verify(new ECDSAVerifier((ECPublicKey) keyPair.getPublic())));
            }
        }
    }

    @Test
    void endpointWithoutSupportedAuthenticationMethodsUsesClientSecretBasic() {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = new HashMap<>();
            config.put(PREFIX + "client-id", CLIENT_ID);
            config.put(PREFIX + "client-secret", "client-secret-fixture-not-a-secret");
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                OauthClientConfiguration clientConfiguration = ctx.getBean(OauthClientConfiguration.class, Qualifiers.byName(CLIENT));
                SecureEndpoint endpoint = new SecureEndpoint() {
                    @Override
                    public String getUrl() {
                        return tokenUrl(authServer);
                    }

                    @Override
                    public @Nullable Set<String> getAuthenticationMethodsSupported() {
                        return null;
                    }
                };
                ClientCredentialsTokenRequestContext requestContext = new ClientCredentialsTokenRequestContext("read", endpoint, clientConfiguration);
                TokenResponse response = Mono.from(ctx.getBean(TokenEndpointClient.class).sendRequest(requestContext)).block();
                assertNotNull(response);
                CapturedRequest request = captured(authServer);
                assertNotNull(request.authorization());
                assertTrue(request.authorization().startsWith("Basic "));
                assertFalse(request.form().containsKey(SecureGrant.KEY_CLIENT_ASSERTION));
            }
        }
    }

    @Test
    void contractDefaultsKeepExistingImplementationsCompatible() {
        ClientAssertionConfiguration defaults = new ClientAssertionConfiguration() { };
        assertEquals(ClientAssertionConfiguration.DEFAULT_ALGORITHM, defaults.getAlgorithm());
        assertEquals(ClientAssertionConfiguration.DEFAULT_LIFETIME, defaults.getLifetime());
        assertTrue(defaults.getAudience().isEmpty());
        assertTrue(defaults.getPrivateKey().isEmpty());
        assertTrue(defaults.getKeyId().isEmpty());
        assertTrue(defaults.getKeyName().isEmpty());
        assertFalse(defaults.isRemoteSigningEnabled());
        assertTrue(SecureEndpointConfiguration.builder().build().getClientAssertion().isEmpty());

        Map<String, String> values = new HashMap<>();
        SecureGrant grantWithoutAssertionSupport = new SecureGrant() {
            @Override
            public void setClientId(String clientId) {
                values.put(KEY_CLIENT_ID, clientId);
            }

            @Override
            public void setClientSecret(String clientSecret) {
                values.put(KEY_CLIENT_SECRET, clientSecret);
            }
        };
        assertThrows(UnsupportedOperationException.class, () -> grantWithoutAssertionSupport.setClientAssertion(REMOTE_ASSERTION));
        assertThrows(UnsupportedOperationException.class, () -> grantWithoutAssertionSupport.setClientAssertionType(ClientAssertionGenerator.JWT_BEARER_ASSERTION_TYPE));
        assertTrue(values.isEmpty());
    }

    @ParameterizedTest
    @ValueSource(strings = {"authorization_code", "password", "refresh_token"})
    void everyGrantBodyCarriesTheClientAssertion(String grantType) throws Exception {
        KeyPair keyPair = ecKeyPair("secp256r1");
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.put(PREFIX + "token.client-assertion.algorithm", "ES256");
            config.put(PREFIX + "token.client-assertion.private-key", pem("PRIVATE KEY", keyPair.getPrivate().getEncoded()));
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                OauthClientConfiguration clientConfiguration = ctx.getBean(OauthClientConfiguration.class, Qualifiers.byName(CLIENT));
                TokenRequestContext<?, TokenResponse> requestContext = switch (grantType) {
                    case "password" -> new OauthPasswordTokenRequestContext(new UsernamePasswordCredentials("user-fixture", "password-fixture"),
                        clientConfiguration.getTokenEndpoint(), clientConfiguration);
                    case "authorization_code" -> {
                        AuthorizationCodeGrant grant = new AuthorizationCodeGrant();
                        grant.setCode("code-fixture");
                        grant.setRedirectUri("https://app.example/callback");
                        grant.setCodeVerifier("verifier-fixture");
                        yield formContext(clientConfiguration, grant.toMap());
                    }
                    default -> {
                        RefreshTokenGrant grant = new RefreshTokenGrant();
                        grant.setRefreshToken("refresh-token-fixture");
                        grant.setScope("read");
                        yield formContext(clientConfiguration, grant);
                    }
                };
                assertNotNull(Mono.from(ctx.getBean(TokenEndpointClient.class).sendRequest(requestContext)).block());
                CapturedRequest request = captured(authServer);
                assertPrivateKeyJwtRequest(request);
                assertEquals(1, request.body().split("(^|&)client_id=", -1).length - 1, request.body());
                assertEquals(grantType, request.form().get("grant_type"));
                switch (grantType) {
                    case "password" -> {
                        assertEquals("user-fixture", request.form().get("username"));
                        assertEquals("password-fixture", request.form().get("password"));
                    }
                    case "authorization_code" -> {
                        assertEquals("code-fixture", request.form().get("code"));
                        assertEquals("https://app.example/callback", request.form().get("redirect_uri"));
                        assertEquals("verifier-fixture", request.form().get("code_verifier"));
                    }
                    default -> {
                        assertEquals("refresh-token-fixture", request.form().get("refresh_token"));
                        assertEquals("read", request.form().get("scope"));
                    }
                }
                SignedJWT jwt = SignedJWT.parse(request.form().get(SecureGrant.KEY_CLIENT_ASSERTION));
                assertTrue(jwt.verify(new ECDSAVerifier((ECPublicKey) keyPair.getPublic())));
            }
        }
    }

    @Test
    void privateKeyJwtTakesPrecedenceOverClientSecretMethods() throws Exception {
        KeyPair keyPair = ecKeyPair("secp256r1");
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.put(PREFIX + "client-secret", "client-secret-fixture-not-a-secret");
            config.put(PREFIX + "token.client-assertion.algorithm", "ES256");
            config.put(PREFIX + "token.client-assertion.private-key", pem("PRIVATE KEY", keyPair.getPrivate().getEncoded()));
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                OauthClientConfiguration clientConfiguration = ctx.getBean(OauthClientConfiguration.class, Qualifiers.byName(CLIENT));
                ClientCredentialsTokenRequestContext requestContext = new ClientCredentialsTokenRequestContext("read",
                    new DefaultSecureEndpoint(tokenUrl(authServer), Set.of(AuthenticationMethods.CLIENT_SECRET_BASIC,
                        AuthenticationMethods.CLIENT_SECRET_POST, AuthenticationMethods.PRIVATE_KEY_JWT)),
                    clientConfiguration);
                assertNotNull(Mono.from(ctx.getBean(TokenEndpointClient.class).sendRequest(requestContext)).block());
                CapturedRequest request = captured(authServer);
                assertPrivateKeyJwtRequest(request);
                SignedJWT jwt = SignedJWT.parse(request.form().get(SecureGrant.KEY_CLIENT_ASSERTION));
                assertTrue(jwt.verify(new ECDSAVerifier((ECPublicKey) keyPair.getPublic())));
            }
        }
    }

    @Test
    void generatorIsInvokedOnlyWhenTheRequestIsSubscribed() {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.put("spec.name", "PrivateKeyJwtCountingSigning");
            config.put(PREFIX + "token.client-assertion.remote-signing-enabled", true);
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                CountingClientAssertionGenerator generator = ctx.getBean(CountingClientAssertionGenerator.class);
                OauthClientConfiguration clientConfiguration = ctx.getBean(OauthClientConfiguration.class, Qualifiers.byName(CLIENT));
                ClientCredentialsTokenRequestContext requestContext = new ClientCredentialsTokenRequestContext("read",
                    clientConfiguration.getTokenEndpoint(), clientConfiguration);
                Publisher<TokenResponse> response = ctx.getBean(TokenEndpointClient.class).sendRequest(requestContext);
                assertEquals(0, generator.invocations.get());
                assertNotNull(Mono.from(response).block());
                assertEquals(1, generator.invocations.get());
                assertEquals(REMOTE_ASSERTION, captured(authServer).form().get(SecureGrant.KEY_CLIENT_ASSERTION));
            }
        }
    }

    @Test
    void aSecretInAdditionalFormParametersFailsBeforeSendingRequest() {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.put("spec.name", "PrivateKeyJwtRemoteSigning");
            config.put(PREFIX + "token.client-assertion.remote-signing-enabled", true);
            config.put(PREFIX + "client-credentials.additional-request-params", Map.of(SecureGrant.KEY_CLIENT_SECRET, "client-secret-fixture"));
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                ConfigurationException error = assertThrows(ConfigurationException.class, () -> assertTokenResponse(ctx));
                assertTrue(error.getMessage().contains("cannot combine private_key_jwt with client_secret"));
                assertNull(authServer.getApplicationContext().getBean(TokenController.class).last());
            }
        }
    }

    @Test
    void concurrentSubscriptionsSendDistinctAssertionsAndLeaveTheOriginalGrantIntact() throws Exception {
        try (EmbeddedServer authServer = authServer()) {
            Map<String, Object> config = privateKeyJwtConfig(authServer);
            config.put(PREFIX + "token.client-assertion.algorithm", "ES256");
            config.put(PREFIX + "token.client-assertion.private-key", pem("PRIVATE KEY", ecKeyPair("secp256r1").getPrivate().getEncoded()));
            try (ApplicationContext ctx = ApplicationContext.run(config)) {
                OauthClientConfiguration client = ctx.getBean(OauthClientConfiguration.class, Qualifiers.byName(CLIENT));
                SecureGrantMap grant = new SecureGrantMap();
                grant.put("grant_type", "client_credentials");
                var response = ctx.getBean(TokenEndpointClient.class).sendRequest(formContext(client, grant));
                Mono.when(response, response).block(Duration.ofSeconds(10));

                var requests = authServer.getApplicationContext().getBean(TokenController.class).requests;
                assertEquals(2, requests.size());
                requests.forEach(PrivateKeyJwtAuthenticationTest::assertPrivateKeyJwtRequest);
                String first = requests.getFirst().form().get(SecureGrant.KEY_CLIENT_ASSERTION);
                String second = requests.getLast().form().get(SecureGrant.KEY_CLIENT_ASSERTION);
                assertNotEquals(SignedJWT.parse(first).getJWTClaimsSet().getJWTID(), SignedJWT.parse(second).getJWTClaimsSet().getJWTID());
                assertEquals(Map.of("grant_type", "client_credentials"), grant);
            }
        }
    }

    private static <G> TokenRequestContext<G, TokenResponse> formContext(OauthClientConfiguration clientConfiguration, G grant) {
        return new AbstractTokenRequestContext<>(MediaType.APPLICATION_FORM_URLENCODED_TYPE, clientConfiguration.getTokenEndpoint(), clientConfiguration) {
            @Override
            public G getGrant() {
                return grant;
            }

            @Override
            public Argument<TokenResponse> getResponseType() {
                return Argument.of(TokenResponse.class);
            }

            @Override
            public Argument<?> getErrorResponseType() {
                return Argument.of(Map.class);
            }
        };
    }

    @Test
    void secureGrantMapRemovesNullClientAssertion() {
        SecureGrantMap secureGrantMap = new SecureGrantMap();
        secureGrantMap.setClientAssertion(REMOTE_ASSERTION);
        secureGrantMap.setClientAssertionType(ClientAssertionGenerator.JWT_BEARER_ASSERTION_TYPE);
        secureGrantMap.setClientAssertion(null);
        secureGrantMap.setClientAssertionType(null);
        assertTrue(secureGrantMap.isEmpty());
    }

    @Test
    void grantsExposeClientAssertion() {
        ClientCredentialsGrant grant = new ClientCredentialsGrant();
        grant.setClientId(CLIENT_ID);
        grant.setClientAssertion(REMOTE_ASSERTION);
        grant.setClientAssertionType(ClientAssertionGenerator.JWT_BEARER_ASSERTION_TYPE);
        Map<String, String> map = grant.toMap();
        assertEquals(REMOTE_ASSERTION, map.get(SecureGrant.KEY_CLIENT_ASSERTION));
        assertEquals(ClientAssertionGenerator.JWT_BEARER_ASSERTION_TYPE, map.get(SecureGrant.KEY_CLIENT_ASSERTION_TYPE));
        assertFalse(map.containsKey(SecureGrant.KEY_CLIENT_SECRET));

        AuthorizationCodeGrant codeGrant = new AuthorizationCodeGrant();
        codeGrant.setCode("code-fixture");
        codeGrant.setClientAssertion(REMOTE_ASSERTION);
        codeGrant.setClientAssertionType(ClientAssertionGenerator.JWT_BEARER_ASSERTION_TYPE);
        assertEquals(REMOTE_ASSERTION, codeGrant.toMap().get(SecureGrant.KEY_CLIENT_ASSERTION));
        assertEquals(ClientAssertionGenerator.JWT_BEARER_ASSERTION_TYPE, codeGrant.toMap().get(SecureGrant.KEY_CLIENT_ASSERTION_TYPE));

        PasswordGrant passwordGrant = new PasswordGrant(new UsernamePasswordCredentials("user-fixture", "password-fixture"),
            OauthClientConfiguration.builder().name(CLIENT).clientId(CLIENT_ID).build());
        passwordGrant.setClientAssertion(REMOTE_ASSERTION);
        passwordGrant.setClientAssertionType(ClientAssertionGenerator.JWT_BEARER_ASSERTION_TYPE);
        assertEquals(REMOTE_ASSERTION, passwordGrant.toMap().get(SecureGrant.KEY_CLIENT_ASSERTION));
        assertEquals(ClientAssertionGenerator.JWT_BEARER_ASSERTION_TYPE, passwordGrant.toMap().get(SecureGrant.KEY_CLIENT_ASSERTION_TYPE));

        SecureGrantMap secureGrantMap = new SecureGrantMap();
        secureGrantMap.setClientAssertion(REMOTE_ASSERTION);
        secureGrantMap.setClientAssertionType(ClientAssertionGenerator.JWT_BEARER_ASSERTION_TYPE);
        assertEquals(REMOTE_ASSERTION, secureGrantMap.get(SecureGrant.KEY_CLIENT_ASSERTION));
        assertEquals(ClientAssertionGenerator.JWT_BEARER_ASSERTION_TYPE, secureGrantMap.get(SecureGrant.KEY_CLIENT_ASSERTION_TYPE));
    }

    private static void assertTokenResponse(ApplicationContext ctx) {
        ClientCredentialsClient client = ctx.getBean(ClientCredentialsClient.class, Qualifiers.byName(CLIENT));
        TokenResponse response = Mono.from(client.requestToken()).block();
        assertNotNull(response);
        assertEquals(ACCESS_TOKEN, response.getAccessToken());
    }

    /**
     * Requests a new token, bypassing the token cache of the client credentials client, so that a token request is sent.
     */
    private static void assertForcedTokenResponse(ApplicationContext ctx) {
        ClientCredentialsClient client = ctx.getBean(ClientCredentialsClient.class, Qualifiers.byName(CLIENT));
        TokenResponse response = Mono.from(client.requestToken(true)).block();
        assertNotNull(response);
        assertEquals(ACCESS_TOKEN, response.getAccessToken());
    }

    private static void assertPrivateKeyJwtRequest(CapturedRequest request) {
        assertNull(request.authorization(), "private_key_jwt must not send an Authorization header");
        assertEquals(CLIENT_ID, request.form().get(SecureGrant.KEY_CLIENT_ID));
        assertEquals(ClientAssertionGenerator.JWT_BEARER_ASSERTION_TYPE, request.form().get(SecureGrant.KEY_CLIENT_ASSERTION_TYPE));
        assertNotNull(request.form().get(SecureGrant.KEY_CLIENT_ASSERTION));
        assertFalse(request.form().containsKey(SecureGrant.KEY_CLIENT_SECRET));
    }

    private static EmbeddedServer authServer() {
        return ApplicationContext.run(EmbeddedServer.class, Map.of("spec.name", "PrivateKeyJwtAuthServer"));
    }

    private static CapturedRequest captured(EmbeddedServer authServer) {
        CapturedRequest request = authServer.getApplicationContext().getBean(TokenController.class).last();
        assertNotNull(request);
        return request;
    }

    private static String tokenUrl(EmbeddedServer authServer) {
        return authServer.getURL() + "/token";
    }

    private static Map<String, Object> privateKeyJwtConfig(EmbeddedServer authServer) {
        return privateKeyJwtConfig(authServer, CLIENT);
    }

    private static String prefix(String clientName) {
        return "micronaut.security.oauth2.clients." + clientName + ".";
    }

    private static Map<String, Object> privateKeyJwtConfig(EmbeddedServer authServer, String clientName) {
        String prefix = prefix(clientName);
        Map<String, Object> config = new HashMap<>();
        config.put(prefix + "client-id", CLIENT_ID);
        config.put(prefix + "grant-type", "client_credentials");
        config.put(prefix + "token.url", tokenUrl(authServer));
        config.put(prefix + "token.authentication-method", AuthenticationMethods.PRIVATE_KEY_JWT);
        config.put(prefix + "token.client-assertion.audience", ISSUER_IDENTIFIER);
        return config;
    }

    private static KeyPair ecKeyPair(String curve) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec(curve));
        return generator.generateKeyPair();
    }

    private static String pem(String type, byte[] der) {
        return "-----BEGIN " + type + "-----\n"
            + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(der)
            + "\n-----END " + type + "-----\n";
    }

    /**
     * Extracts the algorithm specific private key (PKCS#1 for RSA, SEC1 for EC) from a PKCS#8 PrivateKeyInfo:
     * SEQUENCE { INTEGER version, SEQUENCE algorithm, OCTET STRING privateKey }.
     */
    private static byte[] innerPrivateKey(byte[] pkcs8) {
        int[] position = {0};
        readHeader(pkcs8, position, 0x30);
        int versionLength = readHeader(pkcs8, position, 0x02);
        position[0] += versionLength;
        int algorithmLength = readHeader(pkcs8, position, 0x30);
        position[0] += algorithmLength;
        int length = readHeader(pkcs8, position, 0x04);
        return Arrays.copyOfRange(pkcs8, position[0], position[0] + length);
    }

    private static int readHeader(byte[] der, int[] position, int tag) {
        assertEquals(tag, der[position[0]++] & 0xFF);
        int first = der[position[0]++] & 0xFF;
        if ((first & 0x80) == 0) {
            return first;
        }
        int count = first & 0x7F;
        byte[] length = Arrays.copyOfRange(der, position[0], position[0] + count);
        position[0] += count;
        return new BigInteger(1, length).intValueExact();
    }

    private static final byte[] P256_OID = HexFormat.of().parseHex("06082a8648ce3d030107");

    /**
     * Encodes SEQUENCE { INTEGER 1, OCTET STRING privateKey, [0] curve }, the SEC1 form with curve parameters.
     */
    private static byte[] sec1WithCurve(KeyPair keyPair, byte[] curveOid) {
        byte[] scalar = ((java.security.interfaces.ECPrivateKey) keyPair.getPrivate()).getS().toByteArray();
        byte[] privateKey = new byte[32];
        int copied = Math.min(scalar.length, 32);
        System.arraycopy(scalar, scalar.length - copied, privateKey, 32 - copied, copied);
        byte[] inner = new byte[3 + 2 + 32 + 2 + curveOid.length];
        int i = 0;
        inner[i++] = 0x02;
        inner[i++] = 0x01;
        inner[i++] = 0x01;
        inner[i++] = 0x04;
        inner[i++] = 32;
        System.arraycopy(privateKey, 0, inner, i, 32);
        i += 32;
        inner[i++] = (byte) 0xA0;
        inner[i++] = (byte) curveOid.length;
        System.arraycopy(curveOid, 0, inner, i, curveOid.length);
        byte[] der = new byte[2 + inner.length];
        der[0] = 0x30;
        der[1] = (byte) inner.length;
        System.arraycopy(inner, 0, der, 2, inner.length);
        return der;
    }

    private static Map<String, Object> localSigningConfig(String algorithm, String privateKey) {
        Map<String, Object> config = new HashMap<>();
        config.put(PREFIX + "client-id", CLIENT_ID);
        config.put(PREFIX + "token.url", "https://idp.example/token");
        config.put(PREFIX + "token.authentication-method", AuthenticationMethods.PRIVATE_KEY_JWT);
        config.put(PREFIX + "token.client-assertion.algorithm", algorithm);
        config.put(PREFIX + "token.client-assertion.private-key", privateKey);
        return config;
    }

    private static ConfigurationException assertLocalSigningFails(Map<String, Object> config) {
        try (ApplicationContext ctx = ApplicationContext.run(config)) {
            BeanInstantiationException e = assertThrows(BeanInstantiationException.class,
                () -> ctx.getBean(LocalClientAssertionGenerator.class, Qualifiers.byName(CLIENT)));
            ConfigurationException cause = configurationException(e);
            assertNotNull(cause, "a ConfigurationException must cause the failure");
            return cause;
        }
    }

    private static KeyPair rsaKeyPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return generator.generateKeyPair();
    }

    private static @Nullable ConfigurationException configurationException(Throwable e) {
        Throwable cause = e;
        while (cause != null) {
            if (cause instanceof ConfigurationException configurationException) {
                return configurationException;
            }
            cause = cause.getCause();
        }
        return null;
    }

    record CapturedRequest(Map<String, String> form, String body, @Nullable String authorization) {
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtAuthServer")
    @Controller("/token")
    static class TokenController {
        final List<CapturedRequest> requests = new CopyOnWriteArrayList<>();

        @Nullable
        CapturedRequest last() {
            return requests.isEmpty() ? null : requests.getLast();
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
        @Post
        Map<String, Object> token(@Body String body, @Header(HttpHeaders.AUTHORIZATION) @Nullable String authorization) {
            Map<String, String> form = new HashMap<>();
            for (String pair : body.split("&")) {
                int separator = pair.indexOf('=');
                form.put(URLDecoder.decode(pair.substring(0, separator), StandardCharsets.UTF_8),
                    URLDecoder.decode(pair.substring(separator + 1), StandardCharsets.UTF_8));
            }
            requests.add(new CapturedRequest(form, body, authorization));
            return Map.of("access_token", ACCESS_TOKEN, "token_type", "Bearer", "expires_in", 3600);
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtRemoteSigning")
    @Singleton
    @Named(CLIENT)
    static class RemoteClientAssertionGenerator implements ClientAssertionGenerator {
        volatile @Nullable Thread thread;

        @Override
        public String generateAssertion(String clientId, String issuerIdentifier) {
            assertEquals(CLIENT_ID, clientId);
            assertEquals(ISSUER_IDENTIFIER, issuerIdentifier);
            thread = Thread.currentThread();
            return REMOTE_ASSERTION;
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtBlockingSignerConstruction")
    @Singleton
    @Named(CLIENT)
    static class ConstructionThreadClientAssertionGenerator implements ClientAssertionGenerator {
        final Thread constructionThread = Thread.currentThread();

        @Override
        public String generateAssertion(String clientId, String issuerIdentifier) {
            return REMOTE_ASSERTION;
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtApplicationSigning")
    @Singleton
    @Named(CLIENT)
    static class ApplicationClientAssertionGenerator implements ClientAssertionGenerator {
        @Override
        public String generateAssertion(String clientId, String issuerIdentifier) {
            return REMOTE_ASSERTION;
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtPrimarySigning")
    @Primary
    @Singleton
    @Named(CLIENT)
    static class PrimaryClientAssertionGenerator implements ReactiveClientAssertionGenerator {
        @Override
        public @NonNull Publisher<String> generateAssertion(@NonNull String clientId, @NonNull String issuerIdentifier) {
            return Mono.just(REMOTE_ASSERTION);
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtFactorySigning")
    @Factory
    static class ClientAssertionGeneratorFactory {
        @Singleton
        @Named(CLIENT)
        ReactiveClientAssertionGenerator kmsClientAssertionGenerator() {
            return (clientId, issuerIdentifier) -> Mono.just(REMOTE_ASSERTION);
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtFailingSigning")
    @Singleton
    @Named(CLIENT)
    static class FailingClientAssertionGenerator implements ClientAssertionGenerator {
        FailingClientAssertionGenerator() {
            throw new IllegalStateException("KMS client unavailable");
        }

        @Override
        public String generateAssertion(String clientId, String issuerIdentifier) {
            return REMOTE_ASSERTION;
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtCountingSigning")
    @Singleton
    @Named(CLIENT)
    static class CountingClientAssertionGenerator implements ReactiveClientAssertionGenerator {
        final AtomicInteger invocations = new AtomicInteger();

        @Override
        public @NonNull Publisher<String> generateAssertion(@NonNull String clientId, @NonNull String issuerIdentifier) {
            invocations.incrementAndGet();
            return Mono.just(REMOTE_ASSERTION);
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtEmptySigning")
    @Singleton
    @Named(CLIENT)
    static class EmptyClientAssertionGenerator implements ReactiveClientAssertionGenerator {
        @Override
        public @NonNull Publisher<String> generateAssertion(@NonNull String clientId, @NonNull String issuerIdentifier) {
            return Mono.empty();
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtReactiveSigning")
    @Singleton
    @Named(CLIENT)
    static class ReactiveApplicationClientAssertionGenerator implements ReactiveClientAssertionGenerator {
        @Override
        public @NonNull Publisher<String> generateAssertion(@NonNull String clientId, @NonNull String issuerIdentifier) {
            assertEquals(CLIENT_ID, clientId);
            assertEquals(ISSUER_IDENTIFIER, issuerIdentifier);
            return Mono.just(REMOTE_ASSERTION);
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtBothSigning")
    @Singleton
    @Named(CLIENT)
    static class BlockingOfBothClientAssertionGenerator implements ClientAssertionGenerator {
        @Override
        public String generateAssertion(String clientId, String issuerIdentifier) {
            return REMOTE_ASSERTION;
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtBothSigning")
    @Singleton
    @Named(CLIENT)
    static class ReactiveOfBothClientAssertionGenerator implements ReactiveClientAssertionGenerator {
        @Override
        public @NonNull Publisher<String> generateAssertion(@NonNull String clientId, @NonNull String issuerIdentifier) {
            return Mono.just(REMOTE_ASSERTION);
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtTwoBlockingSigning")
    @Singleton
    @Named(CLIENT)
    static class FirstBlockingClientAssertionGenerator implements ClientAssertionGenerator {
        @Override
        public String generateAssertion(String clientId, String issuerIdentifier) {
            return REMOTE_ASSERTION;
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtTwoBlockingSigning")
    @Singleton
    @Named(CLIENT)
    static class SecondBlockingClientAssertionGenerator implements ClientAssertionGenerator {
        @Override
        public String generateAssertion(String clientId, String issuerIdentifier) {
            return REMOTE_ASSERTION;
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtTwoReactiveSigning")
    @Singleton
    @Named(CLIENT)
    static class FirstReactiveClientAssertionGenerator implements ReactiveClientAssertionGenerator {
        @Override
        public @NonNull Publisher<String> generateAssertion(@NonNull String clientId, @NonNull String issuerIdentifier) {
            return Mono.just(REMOTE_ASSERTION);
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtTwoReactiveSigning")
    @Singleton
    @Named(CLIENT)
    static class SecondReactiveClientAssertionGenerator implements ReactiveClientAssertionGenerator {
        @Override
        public @NonNull Publisher<String> generateAssertion(@NonNull String clientId, @NonNull String issuerIdentifier) {
            return Mono.just(REMOTE_ASSERTION);
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtPerClientSigning")
    @Singleton
    @Named(CLIENT)
    static class FirstClientAssertionGenerator implements ReactiveClientAssertionGenerator {
        @Override
        public @NonNull Publisher<String> generateAssertion(@NonNull String clientId, @NonNull String issuerIdentifier) {
            return Mono.just(REMOTE_ASSERTION);
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtPerClientSigning")
    @Singleton
    @Named(OTHER_CLIENT)
    static class OtherClientAssertionGenerator implements ReactiveClientAssertionGenerator {
        @Override
        public @NonNull Publisher<String> generateAssertion(@NonNull String clientId, @NonNull String issuerIdentifier) {
            return Mono.just(OTHER_ASSERTION);
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtTwoFactorySigning")
    @Factory
    static class TwoClientAssertionGeneratorsFactory {
        @Singleton
        @Named(CLIENT)
        ReactiveClientAssertionGenerator primaryKmsGenerator() {
            return (clientId, issuerIdentifier) -> Mono.just(REMOTE_ASSERTION);
        }

        @Singleton
        @Named(CLIENT)
        ReactiveClientAssertionGenerator secondaryKmsGenerator() {
            return (clientId, issuerIdentifier) -> Mono.just(OTHER_ASSERTION);
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtImplicitNameSigning")
    @Singleton
    static class AcmeReactiveClientAssertionGenerator implements ReactiveClientAssertionGenerator {
        @Override
        public @NonNull Publisher<String> generateAssertion(@NonNull String clientId, @NonNull String issuerIdentifier) {
            return Mono.just(REMOTE_ASSERTION);
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtImplicitNameSigning")
    @Singleton
    @Named("ACME")
    static class UpperCaseNamedClientAssertionGenerator implements ReactiveClientAssertionGenerator {
        @Override
        public @NonNull Publisher<String> generateAssertion(@NonNull String clientId, @NonNull String issuerIdentifier) {
            return Mono.just(OTHER_ASSERTION);
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtPrimaryBlockingSigning")
    @Primary
    @Singleton
    @Named(CLIENT)
    static class PrimaryBlockingClientAssertionGenerator implements ClientAssertionGenerator {
        @Override
        public String generateAssertion(String clientId, String issuerIdentifier) {
            return REMOTE_ASSERTION;
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtPrimaryBlockingSigning")
    @Singleton
    @Named(CLIENT)
    static class NonPrimaryBlockingClientAssertionGenerator implements ClientAssertionGenerator {
        @Override
        public String generateAssertion(String clientId, String issuerIdentifier) {
            return OTHER_ASSERTION;
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtPrimaryReactiveSigning")
    @Singleton
    @Named(CLIENT)
    static class NonPrimaryReactiveClientAssertionGenerator implements ReactiveClientAssertionGenerator {
        NonPrimaryReactiveClientAssertionGenerator() {
            throw new IllegalStateException("A generator which is not chosen must not be created");
        }

        @Override
        public @NonNull Publisher<String> generateAssertion(@NonNull String clientId, @NonNull String issuerIdentifier) {
            return Mono.just(OTHER_ASSERTION);
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtPrimaryReactiveSigning")
    @Primary
    @Singleton
    @Named(CLIENT)
    static class PrimaryReactiveClientAssertionGenerator implements ReactiveClientAssertionGenerator {
        @Override
        public @NonNull Publisher<String> generateAssertion(@NonNull String clientId, @NonNull String issuerIdentifier) {
            return Mono.just(REMOTE_ASSERTION);
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtSecondarySigning")
    @Secondary
    @Singleton
    @Named(CLIENT)
    static class SecondaryClientAssertionGenerator implements ReactiveClientAssertionGenerator {
        @Override
        public @NonNull Publisher<String> generateAssertion(@NonNull String clientId, @NonNull String issuerIdentifier) {
            return Mono.just(OTHER_ASSERTION);
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtSecondarySigning")
    @Singleton
    @Named(CLIENT)
    static class NonSecondaryClientAssertionGenerator implements ReactiveClientAssertionGenerator {
        @Override
        public @NonNull Publisher<String> generateAssertion(@NonNull String clientId, @NonNull String issuerIdentifier) {
            return Mono.just(REMOTE_ASSERTION);
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtOrderedSigning")
    @Order(2)
    @Singleton
    @Named(CLIENT)
    static class LowerPrecedenceClientAssertionGenerator implements ClientAssertionGenerator {
        @Override
        public String generateAssertion(String clientId, String issuerIdentifier) {
            return OTHER_ASSERTION;
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtOrderedSigning")
    @Order(1)
    @Singleton
    @Named(CLIENT)
    static class HigherPrecedenceClientAssertionGenerator implements ClientAssertionGenerator {
        @Override
        public String generateAssertion(String clientId, String issuerIdentifier) {
            return REMOTE_ASSERTION;
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtTwoPrimarySigning")
    @Primary
    @Singleton
    @Named(CLIENT)
    static class FirstPrimaryClientAssertionGenerator implements ReactiveClientAssertionGenerator {
        @Override
        public @NonNull Publisher<String> generateAssertion(@NonNull String clientId, @NonNull String issuerIdentifier) {
            return Mono.just(REMOTE_ASSERTION);
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtTwoPrimarySigning")
    @Primary
    @Singleton
    @Named(CLIENT)
    static class SecondPrimaryClientAssertionGenerator implements ReactiveClientAssertionGenerator {
        @Override
        public @NonNull Publisher<String> generateAssertion(@NonNull String clientId, @NonNull String issuerIdentifier) {
            return Mono.just(OTHER_ASSERTION);
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtTwoPrimarySigning")
    @Singleton
    @Named(CLIENT)
    static class NonPrimaryOfTwoPrimaryClientAssertionGenerator implements ReactiveClientAssertionGenerator {
        @Override
        public @NonNull Publisher<String> generateAssertion(@NonNull String clientId, @NonNull String issuerIdentifier) {
            return Mono.just(OTHER_ASSERTION);
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtPrimaryBothSigning")
    @Primary
    @Singleton
    @Named(CLIENT)
    static class PrimaryBlockingOfBothClientAssertionGenerator implements ClientAssertionGenerator {
        @Override
        public String generateAssertion(String clientId, String issuerIdentifier) {
            return REMOTE_ASSERTION;
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtPrimaryBothSigning")
    @Singleton
    @Named(CLIENT)
    static class ReactiveOfPrimaryBothClientAssertionGenerator implements ReactiveClientAssertionGenerator {
        @Override
        public @NonNull Publisher<String> generateAssertion(@NonNull String clientId, @NonNull String issuerIdentifier) {
            return Mono.just(OTHER_ASSERTION);
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtNullSigning")
    @Singleton
    @Named(CLIENT)
    static class NullClientAssertionGenerator implements ClientAssertionGenerator {
        @Override
        @SuppressWarnings("NullAway")
        public String generateAssertion(String clientId, String issuerIdentifier) {
            return null;
        }
    }

    @Requires(property = "spec.name", value = "PrivateKeyJwtBlankSigning")
    @Singleton
    @Named(CLIENT)
    static class BlankClientAssertionGenerator implements ClientAssertionGenerator {
        @Override
        public String generateAssertion(String clientId, String issuerIdentifier) {
            return "  ";
        }
    }
}
