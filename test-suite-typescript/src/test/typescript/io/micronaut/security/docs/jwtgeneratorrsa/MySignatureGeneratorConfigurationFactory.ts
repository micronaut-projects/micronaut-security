//tag::clazz[]
import { Bean, Factory, Requires } from "java:io.micronaut.context.annotation";
import { SignatureGeneratorConfiguration } from "java:io.micronaut.security.token.jwt.signature";
import { RSASignatureGenerator, RSASignatureGeneratorConfiguration } from "java:io.micronaut.security.token.jwt.signature.rsa";
import { Named } from "java:jakarta.inject";
//end::clazz[]

@Requires({ property: "spec.name", value: "RSASignatureGeneratorTest" })
//tag::clazz[]

@Factory
export class MySignatureGeneratorConfigurationFactory {

    @Bean
    @Named("generator") // <1>
    signatureGeneratorConfiguration(configuration: RSASignatureGeneratorConfiguration): SignatureGeneratorConfiguration { // <2>
        return new RSASignatureGenerator(configuration);
    }
}
//end::clazz[]
