package io.micronaut.security.docs.jwtgeneratorrsa

// tag::clazz[]
import io.micronaut.context.annotation.{Bean, Factory, Requires}
import io.micronaut.security.token.jwt.signature.SignatureGeneratorConfiguration
import io.micronaut.security.token.jwt.signature.rsa.{RSASignatureGenerator, RSASignatureGeneratorConfiguration}
import jakarta.inject.Named

// end::clazz[]
@Requires(property = "spec.name", value = "RSASignatureGeneratorTest")
// tag::clazz[]
@Factory
class MySignatureGeneratorConfigurationFactory:

  @Bean
  @Named("generator") // <1>
  def signatureGeneratorConfiguration(configuration: RSASignatureGeneratorConfiguration): SignatureGeneratorConfiguration = // <2>
    RSASignatureGenerator(configuration)
// end::clazz[]
