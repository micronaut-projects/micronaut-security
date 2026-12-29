import { BeanContext } from "java:io.micronaut.context";
import { Property } from "java:io.micronaut.context.annotation";
import { Qualifiers } from "java:io.micronaut.inject.qualifiers";
import { ClientCredentialsClient } from "java:io.micronaut.security.oauth2.client.clientcredentials";
import { MicronautTest } from "java:io.micronaut.test.extensions.junit5.annotation";
import { Inject } from "java:jakarta.inject";
import { Assertions, Test } from "java:org.junit.jupiter.api";
import { MyClass } from "./MyClass";

@Property({ name: "spec.name", value: "ClientCredentialsClientTest" })
@Property({ name: "micronaut.security.oauth2.clients.companyauthserver.client-id", value: "XXX" })
@Property({ name: "micronaut.security.oauth2.clients.companyauthserver.client-secret", value: "YYY" })
@Property({ name: "micronaut.security.oauth2.clients.companyauthserver.token.url", value: "https://foo.bar/token" })
@Property({ name: "micronaut.security.oauth2.clients.companyauthserver.token.auth-method", value: "client_secret_basic" })
@Property({ name: "micronaut.security.oauth2.clients.google.client-id", value: "ZZZZ" })
@Property({ name: "micronaut.security.oauth2.clients.google.client-secret", value: "PPPP" })
@Property({ name: "micronaut.security.oauth2.clients.google.token.url", value: "https://oauth2.googleapis.com/token" })
@MicronautTest({ startApplication: false })
export class ClientCredentialsClientTest {

    @Inject
    private myClass!: MyClass;

    @Inject
    private beanContext!: BeanContext;

    @Test
    clientCredentialsClientsCanBeRetrievedByName(): void {
        const beanContext = this.beanContext;
        Assertions.assertNotNull(this.myClass.getGoogleClientCredentialsClient());
        //tag::getBean[]
        const client = beanContext.getBean(ClientCredentialsClient, Qualifiers.byName("companyauthserver"));
        //end::getBean[]
        Assertions.assertNotNull(client);
    }
}
