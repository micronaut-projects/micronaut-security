import { JWSAlgorithm } from "java:com.nimbusds.jose";
import { RSASSAVerifier } from "java:com.nimbusds.jose.crypto";
import { SignedJWT } from "java:com.nimbusds.jwt";
import { Property, Requires } from "java:io.micronaut.context.annotation";
import { OneObject } from "java:io.micronaut.context.typescript";
import { Authentication } from "java:io.micronaut.security.authentication";
import { TokenGenerator } from "java:io.micronaut.security.token.generator";
import { SignatureGeneratorConfiguration } from "java:io.micronaut.security.token.jwt.signature";
import { RSASignatureGenerator, RSASignatureGeneratorConfiguration } from "java:io.micronaut.security.token.jwt.signature.rsa";
import { MicronautTest } from "java:io.micronaut.test.extensions.junit5.annotation";
import { Inject, Named, Singleton } from "java:jakarta.inject";
import { KeyPair, KeyPairGenerator } from "java:java.security";
import { RSAPrivateKey, RSAPublicKey } from "java:java.security.interfaces";
import { Assertions, Test } from "java:org.junit.jupiter.api";

// one object, so that every event loop has the same key pair
@Requires({ property: "spec.name", value: "RSASignatureGeneratorTest" })
@Singleton
@OneObject
export class MyRSASignatureGeneratorConfiguration implements RSASignatureGeneratorConfiguration {

    private readonly keyPair: KeyPair;

    constructor() {
        const keyPairGenerator = KeyPairGenerator.getInstance("RSA");
        keyPairGenerator.initialize(2048);
        this.keyPair = keyPairGenerator.generateKeyPair();
    }

    getPrivateKey(): RSAPrivateKey {
        return this.keyPair.getPrivate() as RSAPrivateKey;
    }

    getJwsAlgorithm(): JWSAlgorithm {
        return JWSAlgorithm.RS256;
    }

    getPublicKey(): RSAPublicKey {
        return this.keyPair.getPublic() as RSAPublicKey;
    }
}

@Property({ name: "spec.name", value: "RSASignatureGeneratorTest" })
@MicronautTest({ startApplication: false })
export class RSASignatureGeneratorTest {

    @Inject
    @Named("generator")
    private signatureGeneratorConfiguration!: SignatureGeneratorConfiguration;

    @Inject
    private rsaConfiguration!: RSASignatureGeneratorConfiguration;

    @Inject
    private tokenGenerator!: TokenGenerator;

    @Test
    tokensAreSignedWithTheRsaSignatureGenerator(): void {
        Assertions.assertTrue(this.signatureGeneratorConfiguration instanceof RSASignatureGenerator);

        const token = this.tokenGenerator.generateToken(Authentication.build("sherlock"), 3600);
        Assertions.assertTrue(token.isPresent());
        const jwt = SignedJWT.parse(token.get());
        Assertions.assertEquals(JWSAlgorithm.RS256, jwt.getHeader().getAlgorithm());
        Assertions.assertEquals("sherlock", jwt.getJWTClaimsSet().getSubject());

        Assertions.assertTrue(jwt.verify(new RSASSAVerifier(this.rsaConfiguration.getPublicKey())));
        const otherKey = KeyPairGenerator.getInstance("RSA").generateKeyPair().getPublic() as RSAPublicKey;
        Assertions.assertFalse(jwt.verify(new RSASSAVerifier(otherKey)));
    }
}
