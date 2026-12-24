package io.micronaut.security.oauth2.docs.openid;

import com.nimbusds.jwt.JWTClaimsSet;
import io.micronaut.security.authentication.AuthenticationResponse;
import io.micronaut.security.oauth2.endpoint.token.response.JWTOpenIdClaims;
import io.micronaut.security.oauth2.endpoint.token.response.OpenIdAuthenticationMapper;
import io.micronaut.security.oauth2.endpoint.token.response.OpenIdClaims;
import io.micronaut.security.oauth2.endpoint.token.response.OpenIdTokenResponse;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Flux;

import static org.junit.jupiter.api.Assertions.assertEquals;

class OpenIdAuthenticationMapperTest {

    @Test
    void theUsernameIsTheProviderNameAndTheSubject() {
        assertEquals("google:248289761001", username(new GlobalOpenIdAuthenticationMapper(), "google"));
        assertEquals("okta:248289761001", username(new OktaAuthenticationMapper(), "okta"));
    }

    private static String username(OpenIdAuthenticationMapper mapper, String providerName) {
        OpenIdClaims claims = new JWTOpenIdClaims(new JWTClaimsSet.Builder().subject("248289761001").build());
        AuthenticationResponse response = Flux.from(mapper.createAuthenticationResponse(providerName, new OpenIdTokenResponse(), claims, null)).blockFirst();
        return response.getAuthentication().get().getName();
    }
}
