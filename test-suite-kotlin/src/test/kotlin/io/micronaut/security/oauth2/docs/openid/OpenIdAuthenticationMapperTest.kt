package io.micronaut.security.oauth2.docs.openid

import com.nimbusds.jwt.JWTClaimsSet
import io.micronaut.security.oauth2.endpoint.token.response.JWTOpenIdClaims
import io.micronaut.security.oauth2.endpoint.token.response.OpenIdAuthenticationMapper
import io.micronaut.security.oauth2.endpoint.token.response.OpenIdTokenResponse
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import reactor.core.publisher.Flux

internal class OpenIdAuthenticationMapperTest {

    @Test
    fun theUsernameIsTheProviderNameAndTheSubject() {
        assertEquals("google:248289761001", username(GlobalOpenIdAuthenticationMapper(), "google"))
        assertEquals("okta:248289761001", username(OktaAuthenticationMapper(), "okta"))
    }

    private fun username(mapper: OpenIdAuthenticationMapper, providerName: String): String {
        val claims = JWTOpenIdClaims(JWTClaimsSet.Builder().subject("248289761001").build())
        val response = Flux.from(mapper.createAuthenticationResponse(providerName, OpenIdTokenResponse(), claims, null)).blockFirst()!!
        return response.authentication.get().name
    }
}
