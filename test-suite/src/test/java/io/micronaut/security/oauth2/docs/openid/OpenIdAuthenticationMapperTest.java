package io.micronaut.security.oauth2.docs.openid;

import com.nimbusds.jwt.JWTClaimsSet;
import io.micronaut.security.authentication.AuthenticationResponse;
import io.micronaut.security.oauth2.endpoint.token.response.JWTOpenIdClaims;
import io.micronaut.security.oauth2.endpoint.token.response.OpenIdAuthenticationMapper;
import io.micronaut.security.oauth2.endpoint.token.response.OpenIdClaims;
import io.micronaut.security.oauth2.endpoint.token.response.OpenIdTokenResponse;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;

import static org.junit.jupiter.api.Assertions.assertEquals;

class OpenIdAuthenticationMapperTest {

    @Test
    void theUsernameIdentifiesTheUserOfTheProvider() {
        assertEquals("google:123", username(new GlobalOpenIdAuthenticationMapper(), "google"));
        assertEquals("okta:123", username(new OktaAuthenticationMapper(), "okta"));
    }

    private static String username(OpenIdAuthenticationMapper mapper, String provider) {
        OpenIdClaims claims = new JWTOpenIdClaims(new JWTClaimsSet.Builder().subject("123").build());
        AuthenticationResponse response = Mono.from(
            mapper.createAuthenticationResponse(provider, new OpenIdTokenResponse(), claims, null)).block();
        return response.getAuthentication().orElseThrow().getName();
    }
}
