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
package io.micronaut.security.oauth2.endpoint.token.request.clientauth;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.micronaut.context.annotation.EachBean;
import io.micronaut.context.annotation.Factory;
import io.micronaut.context.annotation.Parameter;
import io.micronaut.context.annotation.Requires;
import io.micronaut.context.exceptions.ConfigurationException;
import io.micronaut.context.exceptions.DisabledBeanException;
import io.micronaut.core.annotation.Internal;
import io.micronaut.core.async.annotation.SingleResult;
import io.micronaut.core.io.ResourceResolver;
import io.micronaut.core.util.StringUtils;
import io.micronaut.scheduling.TaskExecutors;
import io.micronaut.security.oauth2.configuration.OauthClientConfiguration;
import io.micronaut.security.oauth2.configuration.endpoints.ClientAssertionConfiguration;
import io.micronaut.security.oauth2.configuration.endpoints.SecureEndpointConfiguration;
import io.micronaut.security.oauth2.endpoint.AuthenticationMethods;
import org.jspecify.annotations.Nullable;
import org.reactivestreams.Publisher;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import jakarta.inject.Named;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Scheduler;
import reactor.core.scheduler.Schedulers;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPrivateKeySpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPrivateCrtKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ExecutorService;

/**
 * Creates a {@link ClientAssertionGenerator} for each OAuth 2.0 client configured with the {@code private_key_jwt}
 * authentication method and a local PEM-encoded private key ({@code token.client-assertion.private-key}).
 *
 * <p>No generator is created when {@code token.client-assertion.remote-signing-enabled} is {@code true}. In that case,
 * the application provides a {@link ClientAssertionGenerator} bean named after the client.</p>
 *
 * @since 5.6.0
 */
@Internal
@Factory
@Requires(classes = SignedJWT.class)
public class DefaultClientAssertionGeneratorFactory {

    private static final Logger LOG = LoggerFactory.getLogger(DefaultClientAssertionGeneratorFactory.class);
    private static final String CLASSPATH_PREFIX = "classpath:";
    private static final String FILE_PREFIX = "file:";
    private static final String PKCS8_HEADER = "-----BEGIN PRIVATE KEY-----";
    private static final String PKCS1_RSA_HEADER = "-----BEGIN RSA PRIVATE KEY-----";
    private static final String SEC1_EC_HEADER = "-----BEGIN EC PRIVATE KEY-----";
    private static final int DER_SEQUENCE = 0x30;
    private static final int DER_INTEGER = 0x02;
    private static final int DER_OCTET_STRING = 0x04;
    private static final int DER_OBJECT_IDENTIFIER = 0x06;
    private static final int DER_CONTEXT_0 = 0xA0;
    private static final String PEM_BEGIN = "-----BEGIN ";
    /**
     * A client assertion is sent once, right after it is signed, so a captured one must not stay usable for long.
     */
    private static final Duration MAX_LIFETIME = Duration.ofMinutes(5);
    /**
     * The {@code typ} header RFC 10070 recommends for client authentication JWTs.
     */
    private static final JOSEObjectType CLIENT_AUTHENTICATION_JWT = new JOSEObjectType("client-authentication+jwt");

    private final ResourceResolver resourceResolver;
    private final Scheduler signingScheduler;

    /**
     * @param resourceResolver The resource resolver used to load the private key from a {@code classpath:} or {@code file:} resource
     * @param blockingExecutor The executor which signs the client assertions, so that RSA signing does not hold the event loop
     */
    public DefaultClientAssertionGeneratorFactory(ResourceResolver resourceResolver,
                                                  @Named(TaskExecutors.BLOCKING) ExecutorService blockingExecutor) {
        this.resourceResolver = resourceResolver;
        this.signingScheduler = Schedulers.fromExecutorService(blockingExecutor);
    }

    /**
     * The generator is created on the first token request of the client, and a missing or invalid private key fails
     * that request. It is not created at startup, because it would then evaluate every {@link OauthClientConfiguration}
     * bean, including application implementations that do not use {@code private_key_jwt}.
     *
     * @param clientConfiguration The OAuth 2.0 client configuration
     * @return A client assertion generator signing with the configured local private key
     */
    @EachBean(OauthClientConfiguration.class)
    LocalClientAssertionGenerator clientAssertionGenerator(@Parameter OauthClientConfiguration clientConfiguration) {
        String clientName = clientConfiguration.getName();
        ClientAssertionConfiguration config = localSigningConfiguration(clientConfiguration);
        String privateKey = config.getPrivateKey()
            .filter(StringUtils::hasText)
            .orElseThrow(() -> new ConfigurationException("OAuth client '" + clientName + "' uses private_key_jwt with local signing but no client-assertion.private-key is configured"));
        Duration lifetime = config.getLifetime();
        if (lifetime.isZero() || lifetime.isNegative() || lifetime.compareTo(MAX_LIFETIME) > 0) {
            throw new ConfigurationException("OAuth client '" + clientName + "' client-assertion.lifetime must be positive and at most 5 minutes");
        }
        JWSAlgorithm algorithm;
        JWSSigner signer;
        try {
            algorithm = parseAlgorithm(config.getAlgorithm());
            signer = createSigner(loadPemContent(privateKey), algorithm);
        } catch (GeneralSecurityException | JOSEException | IOException | IllegalArgumentException e) {
            throw new ConfigurationException("Failed to create the client assertion signer of OAuth client '" + clientName + "': " + e.getMessage(), e);
        }
        if (LOG.isDebugEnabled()) {
            LOG.debug("Created a ClientAssertionGenerator for OAuth client '{}' signing with a local private key", clientName);
        }
        return new DefaultClientAssertionGenerator(signer,
            algorithm,
            config.getKeyId().orElse(null),
            lifetime,
            signingScheduler);
    }

    /**
     * @return The client assertion configuration of a client signing with a local private key
     * @throws DisabledBeanException if the client does not use {@code private_key_jwt} with local signing
     */
    private static ClientAssertionConfiguration localSigningConfiguration(OauthClientConfiguration clientConfiguration) {
        String clientName = clientConfiguration.getName();
        Optional<SecureEndpointConfiguration> token = clientConfiguration.getToken();
        String authMethod = token.flatMap(SecureEndpointConfiguration::getAuthenticationMethod).orElse(null);
        if (!AuthenticationMethods.PRIVATE_KEY_JWT.equals(authMethod)) {
            throw new DisabledBeanException("OAuth client '" + clientName + "' does not use private_key_jwt authentication");
        }
        ClientAssertionConfiguration config = token.flatMap(SecureEndpointConfiguration::getClientAssertion)
            .orElseThrow(() -> new DisabledBeanException("OAuth client '" + clientName + "' uses private_key_jwt but has no client-assertion configuration"));
        if (config.isRemoteSigningEnabled()) {
            throw new DisabledBeanException("OAuth client '" + clientName + "' uses remote signing for the client assertion");
        }
        return config;
    }

    private static JWSAlgorithm parseAlgorithm(String algorithm) {
        JWSAlgorithm jwsAlgorithm = JWSAlgorithm.parse(algorithm);
        if (!isRsa(jwsAlgorithm) && !JWSAlgorithm.Family.EC.contains(jwsAlgorithm)) {
            throw new IllegalArgumentException("Unsupported client assertion signing algorithm: " + algorithm);
        }
        return jwsAlgorithm;
    }

    private static boolean isRsa(JWSAlgorithm algorithm) {
        return JWSAlgorithm.Family.RSA.contains(algorithm);
    }

    private static JWSSigner createSigner(String pemContent, JWSAlgorithm algorithm) throws GeneralSecurityException, JOSEException {
        PrivateKey privateKey = parsePrivateKey(pemContent, algorithm);
        JWSSigner signer;
        if (isRsa(algorithm)) {
            signer = new RSASSASigner(privateKey);
        } else if (privateKey instanceof ECPrivateKey ecPrivateKey) {
            signer = new ECDSASigner(ecPrivateKey);
        } else {
            throw new IllegalArgumentException("The " + algorithm + " algorithm requires an EC private key");
        }
        if (!signer.supportedJWSAlgorithms().contains(algorithm)) {
            throw new IllegalArgumentException("The private key cannot sign with the " + algorithm + " algorithm");
        }
        return signer;
    }

    private String loadPemContent(String privateKeyConfig) throws IOException {
        if (!privateKeyConfig.startsWith(CLASSPATH_PREFIX) && !privateKeyConfig.startsWith(FILE_PREFIX)) {
            return privateKeyConfig;
        }
        InputStream stream = resourceResolver.getResourceAsStream(privateKeyConfig)
            .orElseThrow(() -> new IOException("Private key resource not found: " + privateKeyConfig));
        try (stream) {
            return new String(stream.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static PrivateKey parsePrivateKey(String pemContent, JWSAlgorithm algorithm) throws GeneralSecurityException {
        String pem = pemContent.trim();
        if (pem.indexOf(PEM_BEGIN) != pem.lastIndexOf(PEM_BEGIN)) {
            throw new IllegalArgumentException("The private key must contain a single PEM-encoded key");
        }
        if (pem.contains(PKCS8_HEADER)) {
            KeyFactory keyFactory = KeyFactory.getInstance(isRsa(algorithm) ? "RSA" : "EC");
            return keyFactory.generatePrivate(new PKCS8EncodedKeySpec(decodePem(pem)));
        }
        if (pem.contains(PKCS1_RSA_HEADER)) {
            return parsePkcs1RsaPrivateKey(decodePem(pem));
        }
        if (pem.contains(SEC1_EC_HEADER)) {
            return parseSec1EcPrivateKey(decodePem(pem), algorithm);
        }
        throw new IllegalArgumentException("Unsupported PEM private key format. Supported formats are PKCS#8, PKCS#1 (RSA) and SEC1 (EC)");
    }

    /**
     * Parses an RFC 8017 two-prime {@code RSAPrivateKey} structure: version 0, n, e, d, p, q, dP, dQ, qInv.
     */
    private static RSAPrivateKey parsePkcs1RsaPrivateKey(byte[] der) throws GeneralSecurityException {
        DerReader reader = new DerReader(der);
        reader.readOuterSequence();
        BigInteger version = reader.readPositiveInteger();
        if (version.signum() != 0) {
            throw new IllegalArgumentException("Unsupported PKCS#1 RSA private key version " + describeVersion(version) + ": only two-prime keys are supported");
        }
        BigInteger modulus = reader.readPositiveInteger();
        BigInteger publicExponent = reader.readPositiveInteger();
        BigInteger privateExponent = reader.readPositiveInteger();
        BigInteger primeP = reader.readPositiveInteger();
        BigInteger primeQ = reader.readPositiveInteger();
        BigInteger primeExponentP = reader.readPositiveInteger();
        BigInteger primeExponentQ = reader.readPositiveInteger();
        BigInteger crtCoefficient = reader.readPositiveInteger();
        if (reader.hasMore()) {
            throw new IllegalArgumentException("Unexpected data in the PKCS#1 RSA private key");
        }
        return (RSAPrivateKey) KeyFactory.getInstance("RSA").generatePrivate(new RSAPrivateCrtKeySpec(
            modulus, publicExponent, privateExponent, primeP, primeQ, primeExponentP, primeExponentQ, crtCoefficient));
    }

    /**
     * Parses an RFC 5915 {@code ECPrivateKey} structure: version 1, privateKey, and the optional curve parameters. The
     * curve is derived from the algorithm. A key whose curve parameters name another curve, or whose length or value does
     * not fit the curve, is rejected.
     */
    private static ECPrivateKey parseSec1EcPrivateKey(byte[] der, JWSAlgorithm algorithm) throws GeneralSecurityException {
        DerReader reader = new DerReader(der);
        reader.readOuterSequence();
        BigInteger version = reader.readPositiveInteger();
        if (!BigInteger.ONE.equals(version)) {
            throw new IllegalArgumentException("Unsupported SEC1 EC private key version " + describeVersion(version));
        }
        byte[] privateKey = reader.readOctetString();
        // Nimbus returns null for algorithms other than ES*
        Set<Curve> curves = Curve.forJWSAlgorithm(algorithm);
        if (curves == null) {
            throw new IllegalArgumentException("The " + algorithm + " algorithm cannot sign with an EC private key");
        }
        Curve algorithmCurve = curves.iterator().next();
        if (reader.hasMore() && reader.peek() == DER_CONTEXT_0) {
            reader.expectTag(DER_CONTEXT_0);
            reader.readLength();
            String keyCurve = decodeObjectIdentifier(reader.readValue(DER_OBJECT_IDENTIFIER));
            if (!keyCurve.equals(algorithmCurve.getOID())) {
                throw new IllegalArgumentException("The EC private key is on the curve " + keyCurve + ", but the " + algorithm
                    + " algorithm signs on " + algorithmCurve.getName() + " (" + algorithmCurve.getOID() + ")");
            }
        }
        ECParameterSpec curve = algorithmCurve.toECParameterSpec();
        // RFC 5915 encodes the private key with the byte length of the curve order, and it must be within [1, n - 1]
        BigInteger order = curve.getOrder();
        BigInteger scalar = new BigInteger(1, privateKey);
        if (privateKey.length != (order.bitLength() + 7) / 8 || scalar.signum() == 0 || scalar.compareTo(order) >= 0) {
            throw new IllegalArgumentException("The EC private key does not belong to the curve of the " + algorithm + " algorithm");
        }
        return (ECPrivateKey) KeyFactory.getInstance("EC").generatePrivate(new ECPrivateKeySpec(scalar, curve));
    }

    /**
     * @return The version, unless it is too large to be one, in which case it is content of the key file which must not
     * reach an error message
     */
    private static String describeVersion(BigInteger version) {
        return version.bitLength() <= 8 ? version.toString() : "(invalid)";
    }

    /**
     * @return The dotted form of a DER-encoded object identifier
     */
    private static String decodeObjectIdentifier(byte[] encoded) {
        StringBuilder oid = new StringBuilder();
        long arc = 0;
        for (byte b : encoded) {
            arc = (arc << 7) | (b & 0x7F);
            if ((b & 0x80) == 0) {
                if (oid.isEmpty()) {
                    long first = Math.min(arc / 40, 2);
                    oid.append(first).append('.').append(arc - 40 * first);
                } else {
                    oid.append('.').append(arc);
                }
                arc = 0;
            }
        }
        return oid.toString();
    }

    private static byte[] decodePem(String pem) {
        String base64 = pem.replaceAll("-----(BEGIN|END) [A-Z ]*PRIVATE KEY-----", "")
            .replaceAll("\\s", "");
        return Base64.getDecoder().decode(base64);
    }

    /**
     * Minimal DER reader supporting the elements of PKCS#1 and SEC1 private keys.
     */
    private static final class DerReader {
        private final byte[] data;
        private int position;

        private DerReader(byte[] data) {
            this.data = data;
        }

        /**
         * Reads the header of the outer SEQUENCE, which must span the rest of the data.
         */
        private void readOuterSequence() {
            expectTag(DER_SEQUENCE);
            if (readLength() != data.length - position) {
                throw new IllegalArgumentException("Unexpected data after the DER private key");
            }
        }

        private boolean hasMore() {
            return position < data.length;
        }

        private int peek() {
            return data[position] & 0xFF;
        }

        private void expectTag(int expectedTag) {
            int actualTag = readByte();
            if (actualTag != expectedTag) {
                throw new IllegalArgumentException("Expected DER tag 0x" + Integer.toHexString(expectedTag)
                    + " but found 0x" + Integer.toHexString(actualTag));
            }
        }

        private int readByte() {
            if (position >= data.length) {
                throw new IllegalArgumentException("Unexpected end of DER data");
            }
            return data[position++] & 0xFF;
        }

        private int readLength() {
            int first = readByte();
            if ((first & 0x80) == 0) {
                return first;
            }
            int count = first & 0x7F;
            if (count == 0 || count > 4) {
                throw new IllegalArgumentException("Unsupported DER length encoding");
            }
            int length = 0;
            for (int i = 0; i < count; i++) {
                length = (length << 8) | readByte();
            }
            return length;
        }

        private byte[] readValue(int tag) {
            expectTag(tag);
            int length = readLength();
            if (length < 0 || length > data.length - position) {
                throw new IllegalArgumentException("Invalid DER length");
            }
            byte[] value = new byte[length];
            System.arraycopy(data, position, value, 0, length);
            position += length;
            return value;
        }

        private BigInteger readPositiveInteger() {
            return new BigInteger(1, readValue(DER_INTEGER));
        }

        private byte[] readOctetString() {
            return readValue(DER_OCTET_STRING);
        }
    }

    /**
     * {@link ClientAssertionGenerator} signing the client assertion with Nimbus JOSE + JWT.
     *
     * @param signer The JWS signer
     * @param algorithm The JWS algorithm
     * @param keyId The {@code kid} header value
     * @param lifetime The client assertion lifetime
     * @param scheduler The scheduler which signs the client assertion
     */
    private record DefaultClientAssertionGenerator(JWSSigner signer,
                                                   JWSAlgorithm algorithm,
                                                   @Nullable String keyId,
                                                   Duration lifetime,
                                                   Scheduler scheduler) implements LocalClientAssertionGenerator {

        @Override
        @SingleResult
        public Publisher<String> generateAssertion(String clientId, String issuerIdentifier) {
            return Mono.fromCallable(() -> {
                Instant now = Instant.now();
                JWSHeader.Builder header = new JWSHeader.Builder(algorithm).type(CLIENT_AUTHENTICATION_JWT);
                if (keyId != null) {
                    header.keyID(keyId);
                }
                JWTClaimsSet claims = new JWTClaimsSet.Builder()
                    .issuer(clientId)
                    .subject(clientId)
                    .audience(issuerIdentifier)
                    .jwtID(UUID.randomUUID().toString())
                    .issueTime(Date.from(now))
                    .expirationTime(Date.from(now.plus(lifetime)))
                    .build();
                SignedJWT signedJWT = new SignedJWT(header.build(), claims);
                signedJWT.sign(signer);
                return signedJWT.serialize();
            }).subscribeOn(scheduler);
        }
    }
}
