package io.micronaut.security.docs.jwtencryption

import org.bouncycastle.openssl.jcajce.{JcaPEMWriter, JcaPKCS8Generator}
import org.junit.jupiter.api.Assertions.{assertEquals, assertTrue}
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir

import java.nio.file.{Files, Path}
import scala.util.Using

class KeyPairProviderTest:

  private val pkcs1Path = "src/test/resources/rsa-2048bit-key-pair.pem"

  @Test
  def readsTheSameKeyPairFromPkcs1AndPkcs8(@TempDir directory: Path): Unit =
    val pkcs1 = KeyPairProvider.keyPair(pkcs1Path).get
    val file = directory.resolve("pkcs8.pem")
    Using.resource(JcaPEMWriter(Files.newBufferedWriter(file))) { writer =>
      writer.writeObject(JcaPKCS8Generator(pkcs1.getPrivate, null))
    }
    assertTrue(Files.readString(file).startsWith("-----BEGIN PRIVATE KEY-----"))

    val pkcs8 = KeyPairProvider.keyPair(file.toString).get
    assertEquals(pkcs1.getPublic, pkcs8.getPublic)
    assertEquals(pkcs1.getPrivate, pkcs8.getPrivate)

  @Test
  def returnsNoneWithoutAKey(@TempDir directory: Path): Unit =
    val empty = Files.createFile(directory.resolve("empty.pem"))
    assertEquals(None, KeyPairProvider.keyPair(empty.toString))
    assertEquals(None, KeyPairProvider.keyPair(directory.resolve("missing.pem").toString))
