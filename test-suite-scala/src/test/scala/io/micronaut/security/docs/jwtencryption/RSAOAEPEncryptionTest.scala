package io.micronaut.security.docs.jwtencryption

import com.nimbusds.jwt.{EncryptedJWT, JWTParser}
import io.micronaut.context.annotation.Property
import io.micronaut.http.HttpRequest
import io.micronaut.security.authentication.Authentication
import io.micronaut.security.token.generator.TokenGenerator
import io.micronaut.security.token.jwt.encryption.EncryptionConfiguration
import io.micronaut.security.token.jwt.encryption.rsa.RSAEncryption
import io.micronaut.security.token.validator.TokenValidator
import io.micronaut.test.extensions.junit5.annotation.MicronautTest
import jakarta.inject.Named
import org.junit.jupiter.api.Assertions.{assertEquals, assertInstanceOf, assertNotNull, assertTrue}
import org.junit.jupiter.api.Test
import reactor.core.publisher.Mono

@Property(name = "spec.name", value = "RSAOAEPEncryptionTest")
@Property(name = "pem.path", value = "src/test/resources/rsa-2048bit-key-pair.pem")
@Property(name = "micronaut.security.token.jwt.signatures.secret.generator.secret", value = "pleaseChangeThisSecretForANewOne")
@MicronautTest(startApplication = false)
class RSAOAEPEncryptionTest:

  @Test
  def tokensAreEncryptedWithTheRsaKeyPair(
    @Named("generator") encryptionConfiguration: EncryptionConfiguration,
    tokenGenerator: TokenGenerator,
    tokenValidator: TokenValidator[HttpRequest[?]]
  ): Unit =
    assertInstanceOf(classOf[RSAEncryption], encryptionConfiguration)

    val token = tokenGenerator.generateToken(Authentication.build("sherlock"), 3600)

    assertTrue(token.isPresent)
    assertInstanceOf(classOf[EncryptedJWT], JWTParser.parse(token.get))

    val authentication = Mono.from(tokenValidator.validateToken(token.get, null)).block()

    assertNotNull(authentication)
    assertEquals("sherlock", authentication.getName)
