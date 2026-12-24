import { BeanContext } from "java:io.micronaut.context";
import { Qualifiers } from "java:io.micronaut.inject.qualifiers";
import { DefaultOpenIdAuthenticationMapper, OpenIdAuthenticationMapper } from "java:io.micronaut.security.oauth2.endpoint.token.response";
import { MicronautTest } from "java:io.micronaut.test.extensions.junit5.annotation";
import { Inject } from "java:jakarta.inject";
import { Assertions, Test } from "java:org.junit.jupiter.api";

@MicronautTest({ startApplication: false })
export class OpenIdAuthenticationMapperTest {

    @Inject
    private beanContext!: BeanContext;

    @Test
    theMappersOfTheApplicationAreUsed(): void {
        Assertions.assertTrue(this.beanContext.containsBean(OpenIdAuthenticationMapper, Qualifiers.byName("okta")));
        const mappers = [...this.beanContext.getBeansOfType(OpenIdAuthenticationMapper)];
        Assertions.assertEquals(2, mappers.length);
        Assertions.assertFalse(mappers.some(mapper => mapper instanceof DefaultOpenIdAuthenticationMapper));
    }
}
