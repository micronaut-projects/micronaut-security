//tag::clazz[]
import { EncryptionMethod, JWEAlgorithm } from "java:com.nimbusds.jose";
import { Requires, Value } from "java:io.micronaut.context.annotation";
import { RSAEncryptionConfiguration } from "java:io.micronaut.security.token.jwt.encryption.rsa";
import { Named, Singleton } from "java:jakarta.inject";
import { RSAPrivateKey, RSAPublicKey } from "java:java.security.interfaces";
import { keyPair } from "./KeyPairProvider";
//end::clazz[]

@Requires({ property: "spec.name", value: "RSAOAEPEncryptionTest" })
//tag::clazz[]

@Named("generator") // <1>
@Singleton
export class RSAOAEPEncryptionConfiguration implements RSAEncryptionConfiguration {

    private readonly rsaPrivateKey!: RSAPrivateKey;
    private readonly rsaPublicKey!: RSAPublicKey;

    constructor(@Value("${pem.path}") pemPath: string) {
        const keys = keyPair(pemPath);
        if (keys !== null) {
            this.rsaPublicKey = keys.getPublic() as RSAPublicKey;
            this.rsaPrivateKey = keys.getPrivate() as RSAPrivateKey;
        }
    }

    getPublicKey(): RSAPublicKey {
        return this.rsaPublicKey;
    }

    getPrivateKey(): RSAPrivateKey {
        return this.rsaPrivateKey;
    }

    getJweAlgorithm(): JWEAlgorithm {
        return JWEAlgorithm.RSA_OAEP_256;
    }

    getEncryptionMethod(): EncryptionMethod {
        return EncryptionMethod.A128GCM;
    }
}
//end::clazz[]
