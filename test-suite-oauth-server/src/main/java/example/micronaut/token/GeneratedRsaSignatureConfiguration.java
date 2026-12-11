package example.micronaut.token;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import io.micronaut.security.token.jwt.endpoints.JwkProvider;
import io.micronaut.security.token.jwt.signature.rsa.RSASignatureGeneratorConfiguration;
import jakarta.inject.Named;
import jakarta.inject.Singleton;

import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.List;
import java.util.UUID;

/**
 * The key which signs the access tokens. The public key is published by the {@code /keys} endpoint of Micronaut
 * Security so that resource servers can validate the tokens.
 *
 * <p>This sample generates a new key every time it starts, so tokens do not survive a restart and every instance has
 * its own key. A real authorization server loads its keys from a secrets manager and rotates them.</p>
 */
@Named("generator")
@Singleton
class GeneratedRsaSignatureConfiguration implements RSASignatureGeneratorConfiguration, JwkProvider {

    private static final int KEY_SIZE = 2048;

    private final RSAKey rsaKey;
    private final RSAPublicKey publicKey;
    private final RSAPrivateKey privateKey;

    GeneratedRsaSignatureConfiguration() {
        try {
            this.rsaKey = new RSAKeyGenerator(KEY_SIZE)
                .algorithm(JWSAlgorithm.RS256)
                .keyUse(KeyUse.SIGNATURE)
                .keyID(UUID.randomUUID().toString())
                .generate();
            this.publicKey = rsaKey.toRSAPublicKey();
            this.privateKey = rsaKey.toRSAPrivateKey();
        } catch (JOSEException e) {
            throw new IllegalStateException("Could not generate the key which signs the access tokens", e);
        }
    }

    @Override
    public RSAPublicKey getPublicKey() {
        return publicKey;
    }

    @Override
    public RSAPrivateKey getPrivateKey() {
        return privateKey;
    }

    @Override
    public JWSAlgorithm getJwsAlgorithm() {
        return JWSAlgorithm.RS256;
    }

    @Override
    public List<JWK> retrieveJsonWebKeys() {
        return List.of(rsaKey.toPublicJWK());
    }
}
