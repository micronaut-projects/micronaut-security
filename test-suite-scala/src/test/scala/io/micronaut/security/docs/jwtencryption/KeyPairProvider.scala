package io.micronaut.security.docs.jwtencryption

// tag::clazz[]
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.openssl.{PEMKeyPair, PEMParser}
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter
import org.slf4j.LoggerFactory

import java.io.IOException
import java.nio.file.{Files, NoSuchFileException, Paths}
import java.security.{KeyPair, Security}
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
        // Parse the key pair and convert it to Java (JCA) format
        val pemKeyPair = pemParser.readObject().asInstanceOf[PEMKeyPair]
        Some(JcaPEMKeyConverter().getKeyPair(pemKeyPair))
      }
    catch
      case _: NoSuchFileException =>
        LOG.warn("file not found: {}", pemPath)
        None
      case e: IOException =>
        LOG.warn("cannot read the key pair: {}", e.getMessage)
        None
// end::clazz[]
