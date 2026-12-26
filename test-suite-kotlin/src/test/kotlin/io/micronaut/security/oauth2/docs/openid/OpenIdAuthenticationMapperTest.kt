package io.micronaut.security.oauth2.docs.openid

import com.nimbusds.jwt.JWTClaimsSet
import io.micronaut.security.authentication.AuthenticationResponse
import io.micronaut.security.oauth2.endpoint.token.response.JWTOpenIdClaims
import io.micronaut.security.oauth2.endpoint.token.response.OpenIdAuthenticationMapper
import io.micronaut.security.oauth2.endpoint.token.response.OpenIdTokenResponse
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Test
import reactor.core.publisher.Flux

internal class OpenIdAuthenticationMapperTest {

    @Test
    fun theUsernameIsTheProviderNameAndTheSubject() {
        assertEquals("google:248289761001", username(GlobalOpenIdAuthenticationMapper(), "google"))
        assertEquals("okta:248289761001", username(OktaAuthenticationMapper(), "okta"))
    }

    @Test
    fun aTokenWithoutASubjectIsAFailure() {
        val claims = JWTClaimsSet.Builder().build()
        assertFalse(response(GlobalOpenIdAuthenticationMapper(), "google", claims).isAuthenticated)
        assertFalse(response(OktaAuthenticationMapper(), "okta", claims).isAuthenticated)
    }

    private fun username(mapper: OpenIdAuthenticationMapper, providerName: String): String {
        val claims = JWTClaimsSet.Builder().subject("248289761001").build()
        return response(mapper, providerName, claims).authentication.get().name
    }

    private fun response(mapper: OpenIdAuthenticationMapper, providerName: String, claims: JWTClaimsSet): AuthenticationResponse {
        return Flux.from(mapper.createAuthenticationResponse(providerName, OpenIdTokenResponse(), JWTOpenIdClaims(claims), null)).blockFirst()!!
    }
}
