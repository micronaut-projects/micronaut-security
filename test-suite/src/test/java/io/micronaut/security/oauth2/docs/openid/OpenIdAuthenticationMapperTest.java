package io.micronaut.security.oauth2.docs.openid;

import com.nimbusds.jwt.JWTClaimsSet;
import io.micronaut.security.authentication.AuthenticationResponse;
import io.micronaut.security.oauth2.endpoint.token.response.JWTOpenIdClaims;
import io.micronaut.security.oauth2.endpoint.token.response.OpenIdAuthenticationMapper;
import io.micronaut.security.oauth2.endpoint.token.response.OpenIdClaims;
import io.micronaut.security.oauth2.endpoint.token.response.OpenIdTokenResponse;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

class OpenIdAuthenticationMapperTest {

    @Test
    void theUsernameIdentifiesTheUserOfTheProvider() {
        for (String subject : List.of("123", "456")) {
            assertEquals("google:" + subject, username(new GlobalOpenIdAuthenticationMapper(), "google", subject));
            assertEquals("okta:" + subject, username(new OktaAuthenticationMapper(), "okta", subject));
        }
    }

    private static String username(OpenIdAuthenticationMapper mapper, String provider, String subject) {
        OpenIdClaims claims = new JWTOpenIdClaims(new JWTClaimsSet.Builder().subject(subject).build());
        AuthenticationResponse response = Mono.from(
            mapper.createAuthenticationResponse(provider, new OpenIdTokenResponse(), claims, null)).block();
        return response.getAuthentication().orElseThrow().getName();
    }
}
