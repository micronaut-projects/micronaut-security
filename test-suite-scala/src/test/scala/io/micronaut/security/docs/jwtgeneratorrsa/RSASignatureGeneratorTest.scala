package io.micronaut.security.docs.jwtgeneratorrsa

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jwt.SignedJWT
import io.micronaut.context.annotation.{Property, Requires}
import io.micronaut.security.authentication.Authentication
import io.micronaut.security.token.generator.TokenGenerator
import io.micronaut.security.token.jwt.signature.SignatureGeneratorConfiguration
import io.micronaut.security.token.jwt.signature.rsa.{RSASignatureGenerator, RSASignatureGeneratorConfiguration}
import io.micronaut.test.extensions.junit5.annotation.MicronautTest
import jakarta.inject.{Named, Singleton}
import org.junit.jupiter.api.Assertions.{assertEquals, assertInstanceOf, assertTrue}
import org.junit.jupiter.api.Test

import java.security.KeyPairGenerator
import java.security.interfaces.{RSAPrivateKey, RSAPublicKey}

@Property(name = "spec.name", value = "RSASignatureGeneratorTest")
@MicronautTest(startApplication = false)
class RSASignatureGeneratorTest:

  @Test
  def tokensAreSignedWithTheRsaSignatureGenerator(
    @Named("generator") signatureGeneratorConfiguration: SignatureGeneratorConfiguration,
    tokenGenerator: TokenGenerator
  ): Unit =
    assertInstanceOf(classOf[RSASignatureGenerator], signatureGeneratorConfiguration)

    val token = tokenGenerator.generateToken(Authentication.build("sherlock"), 3600)
    assertTrue(token.isPresent)

    val jwt = SignedJWT.parse(token.get)
    assertEquals(JWSAlgorithm.RS256, jwt.getHeader.getAlgorithm)
    assertEquals("sherlock", jwt.getJWTClaimsSet.getSubject)

@Requires(property = "spec.name", value = "RSASignatureGeneratorTest")
@Singleton
class MyRSASignatureGeneratorConfiguration extends RSASignatureGeneratorConfiguration:

  private val keyPair =
    val keyPairGenerator = KeyPairGenerator.getInstance("RSA")
    keyPairGenerator.initialize(2048)
    keyPairGenerator.generateKeyPair()

  override def getPrivateKey: RSAPrivateKey = keyPair.getPrivate.asInstanceOf[RSAPrivateKey]

  override def getJwsAlgorithm: JWSAlgorithm = JWSAlgorithm.RS256

  override def getPublicKey: RSAPublicKey = keyPair.getPublic.asInstanceOf[RSAPublicKey]
