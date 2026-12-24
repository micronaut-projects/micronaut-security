import { JWTClaimsSet } from "java:com.nimbusds.jwt";
import { BeanContext } from "java:io.micronaut.context";
import { Qualifiers } from "java:io.micronaut.inject.qualifiers";
import {
    DefaultOpenIdAuthenticationMapper, JWTOpenIdClaims, OpenIdAuthenticationMapper, OpenIdTokenResponse
} from "java:io.micronaut.security.oauth2.endpoint.token.response";
import { MicronautTest } from "java:io.micronaut.test.extensions.junit5.annotation";
import { Inject, Named } from "java:jakarta.inject";
import { Assertions, Test } from "java:org.junit.jupiter.api";
import { GlobalOpenIdAuthenticationMapper } from "./GlobalOpenIdAuthenticationMapper";
import { OktaAuthenticationMapper } from "./OktaAuthenticationMapper";

@MicronautTest({ startApplication: false })
export class OpenIdAuthenticationMapperTest {

    @Inject
    private beanContext!: BeanContext;

    @Inject
    private globalMapper!: GlobalOpenIdAuthenticationMapper;

    @Inject
    @Named("okta")
    private oktaMapper!: OktaAuthenticationMapper;

    @Test
    theMappersOfTheApplicationAreUsed(): void {
        Assertions.assertTrue(this.beanContext.containsBean(OpenIdAuthenticationMapper, Qualifiers.byName("okta")));
        const mappers = [...this.beanContext.getBeansOfType(OpenIdAuthenticationMapper)];
        Assertions.assertEquals(2, mappers.length);
        Assertions.assertFalse(mappers.some(mapper => mapper instanceof DefaultOpenIdAuthenticationMapper));
    }

    @Test
    async theUsernameIsTheProviderNameAndTheSubject(): Promise<void> {
        const claims = new JWTOpenIdClaims(new JWTClaimsSet.Builder().subject("248289761001").build());

        const { value: global } = await this.globalMapper.createAuthenticationResponse("google", new OpenIdTokenResponse(), claims, null).next();
        Assertions.assertEquals("google:248289761001", global.getAuthentication().get().getName());

        const { value: okta } = await this.oktaMapper.createAuthenticationResponse("okta", new OpenIdTokenResponse(), claims, null).next();
        Assertions.assertEquals("okta:248289761001", okta.getAuthentication().get().getName());
    }

    @Test
    async aTokenWithoutASubjectIsAFailure(): Promise<void> {
        const claims = new JWTOpenIdClaims(new JWTClaimsSet.Builder().build());

        const globalResponses = this.globalMapper.createAuthenticationResponse("google", new OpenIdTokenResponse(), claims, null);
        Assertions.assertFalse((await globalResponses.next()).value.isAuthenticated());
        Assertions.assertEquals(true, (await globalResponses.next()).done);

        const oktaResponses = this.oktaMapper.createAuthenticationResponse("okta", new OpenIdTokenResponse(), claims, null);
        Assertions.assertFalse((await oktaResponses.next()).value.isAuthenticated());
        Assertions.assertEquals(true, (await oktaResponses.next()).done);
    }
}
