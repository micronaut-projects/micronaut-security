package io.micronaut.security.docs.jwtencryption

// tag::clazz[]
import com.nimbusds.jose.{EncryptionMethod, JWEAlgorithm}
import io.micronaut.context.annotation.{Requires, Value}
import io.micronaut.security.token.jwt.encryption.rsa.RSAEncryptionConfiguration
import jakarta.inject.{Named, Singleton}

import java.security.interfaces.{RSAPrivateKey, RSAPublicKey}

// end::clazz[]
@Requires(property = "spec.name", value = "RSAOAEPEncryptionTest")
// tag::clazz[]
@Named("generator") // <1>
@Singleton
class RSAOAEPEncryptionConfiguration(@Value("${pem.path}") pemPath: String) extends RSAEncryptionConfiguration:

  private val keyPair = KeyPairProvider.keyPair(pemPath)

  override def getPublicKey: RSAPublicKey =
    keyPair.map(_.getPublic.asInstanceOf[RSAPublicKey]).orNull

  override def getPrivateKey: RSAPrivateKey =
    keyPair.map(_.getPrivate.asInstanceOf[RSAPrivateKey]).orNull

  override def getJweAlgorithm: JWEAlgorithm = JWEAlgorithm.RSA_OAEP_256

  override def getEncryptionMethod: EncryptionMethod = EncryptionMethod.A128GCM
// end::clazz[]
