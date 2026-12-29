import { EncryptedJWT, JWTParser } from "java:com.nimbusds.jwt";
import { Property } from "java:io.micronaut.context.annotation";
import { Authentication } from "java:io.micronaut.security.authentication";
import { TokenGenerator } from "java:io.micronaut.security.token.generator";
import { EncryptionConfiguration } from "java:io.micronaut.security.token.jwt.encryption";
import { RSAEncryption } from "java:io.micronaut.security.token.jwt.encryption.rsa";
import { TokenValidator } from "java:io.micronaut.security.token.validator";
import { MicronautTest } from "java:io.micronaut.test.extensions.junit5.annotation";
import { Inject, Named } from "java:jakarta.inject";
import { Assertions, Test } from "java:org.junit.jupiter.api";

@Property({ name: "spec.name", value: "RSAOAEPEncryptionTest" })
@Property({ name: "pem.path", value: "src/test/resources/rsa-2048bit-key-pair.pem" })
@Property({ name: "micronaut.security.token.jwt.signatures.secret.generator.secret", value: "pleaseChangeThisSecretForANewOne" })
@MicronautTest({ startApplication: false })
export class RSAOAEPEncryptionTest {

    @Inject
    @Named("generator")
    private encryptionConfiguration!: EncryptionConfiguration;

    @Inject
    private tokenGenerator!: TokenGenerator;

    @Inject
    private tokenValidator!: TokenValidator<any>;

    @Test
    async tokensAreEncryptedWithTheRsaKeyPair(): Promise<void> {
        Assertions.assertTrue(this.encryptionConfiguration instanceof RSAEncryption);

        const token = this.tokenGenerator.generateToken(Authentication.build("sherlock"), 3600);
        Assertions.assertTrue(token.isPresent());
        Assertions.assertTrue(JWTParser.parse(token.get()) instanceof EncryptedJWT);

        const authentication = await this.tokenValidator.validateToken(token.get(), null);
        Assertions.assertEquals("sherlock", authentication?.getName());
    }
}
