package io.micronaut.security.oauth2.docs.openid;

import com.nimbusds.jwt.JWTClaimsSet;
import io.micronaut.security.authentication.AuthenticationResponse;
import io.micronaut.security.oauth2.endpoint.token.response.JWTOpenIdClaims;
import io.micronaut.security.oauth2.endpoint.token.response.OpenIdAuthenticationMapper;
import io.micronaut.security.oauth2.endpoint.token.response.OpenIdTokenResponse;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Flux;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

class OpenIdAuthenticationMapperTest {

    @Test
    void theUsernameIsTheProviderNameAndTheSubject() {
        assertEquals("google:248289761001", username(new GlobalOpenIdAuthenticationMapper(), "google"));
        assertEquals("okta:248289761001", username(new OktaAuthenticationMapper(), "okta"));
    }

    @Test
    void aTokenWithoutASubjectIsAFailure() {
        JWTClaimsSet claims = new JWTClaimsSet.Builder().build();
        assertFalse(response(new GlobalOpenIdAuthenticationMapper(), "google", claims).isAuthenticated());
        assertFalse(response(new OktaAuthenticationMapper(), "okta", claims).isAuthenticated());
    }

    private static String username(OpenIdAuthenticationMapper mapper, String providerName) {
        JWTClaimsSet claims = new JWTClaimsSet.Builder().subject("248289761001").build();
        return response(mapper, providerName, claims).getAuthentication().get().getName();
    }

    private static AuthenticationResponse response(OpenIdAuthenticationMapper mapper, String providerName, JWTClaimsSet claims) {
        return Flux.from(mapper.createAuthenticationResponse(providerName, new OpenIdTokenResponse(), new JWTOpenIdClaims(claims), null)).blockFirst();
    }
}
