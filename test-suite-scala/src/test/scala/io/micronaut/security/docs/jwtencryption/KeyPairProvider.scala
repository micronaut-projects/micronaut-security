package io.micronaut.security.docs.jwtencryption

// tag::clazz[]
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.openssl.{PEMKeyPair, PEMParser}
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter
import org.slf4j.LoggerFactory

import java.io.IOException
import java.nio.file.{Files, NoSuchFileException, Paths}
import java.security.{KeyFactory, KeyPair, PrivateKey, Security}
import java.security.interfaces.RSAPrivateCrtKey
import java.security.spec.RSAPublicKeySpec
import scala.util.Using

object KeyPairProvider:

  private val LOG = LoggerFactory.getLogger(KeyPairProvider.getClass)

  /**
   * @param pemPath Full path to PEM file.
   * @return the key pair, or `None` if the PEM file cannot be read.
   */
  def keyPair(pemPath: String): Option[KeyPair] =
    // Load BouncyCastle as JCA provider
    Security.addProvider(BouncyCastleProvider())

    try
      Using.resource(PEMParser(Files.newBufferedReader(Paths.get(pemPath)))) { pemParser =>
        val converter = JcaPEMKeyConverter()
        pemParser.readObject() match
          // BEGIN RSA PRIVATE KEY (PKCS#1)
          case pemKeyPair: PEMKeyPair => Some(converter.getKeyPair(pemKeyPair))
          // BEGIN PRIVATE KEY (PKCS#8), which OpenSSL 3 and later write
          case privateKeyInfo: PrivateKeyInfo => rsaKeyPair(converter.getPrivateKey(privateKeyInfo))
          case _ =>
            LOG.warn("no private key found: {}", pemPath)
            None
      }
    catch
      case _: NoSuchFileException =>
        LOG.warn("file not found: {}", pemPath)
        None
      case e: IOException =>
        LOG.warn("cannot read the key pair: {}", e.getMessage)
        None

  // A PKCS#8 file holds only the private key, but the public key can be derived from it
  private def rsaKeyPair(privateKey: PrivateKey): Option[KeyPair] =
    privateKey match
      case key: RSAPrivateCrtKey =>
        val publicKeySpec = RSAPublicKeySpec(key.getModulus, key.getPublicExponent)
        Some(KeyPair(KeyFactory.getInstance("RSA").generatePublic(publicKeySpec), key))
      case _ =>
        LOG.warn("not an RSA key: {}", privateKey.getAlgorithm)
        None
// end::clazz[]
