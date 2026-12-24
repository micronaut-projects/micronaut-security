package io.micronaut.security.oauth2.docs.openid

import com.nimbusds.jwt.JWTClaimsSet
import io.micronaut.security.oauth2.endpoint.token.response.JWTOpenIdClaims
import io.micronaut.security.oauth2.endpoint.token.response.OpenIdTokenResponse
import reactor.core.publisher.Flux
import spock.lang.Specification

class OpenIdAuthenticationMapperSpec extends Specification {

    void "the username of #mapper.class.simpleName is the provider name and the subject"() {
        given:
        def claims = new JWTOpenIdClaims(new JWTClaimsSet.Builder().subject("248289761001").build())

        when:
        def response = Flux.from(mapper.createAuthenticationResponse(providerName, new OpenIdTokenResponse(), claims, null)).blockFirst()

        then:
        response.authentication.get().name == username

        where:
        mapper                                 | providerName || username
        new GlobalOpenIdAuthenticationMapper() | "google"     || "google:248289761001"
        new OktaAuthenticationMapper()         | "okta"       || "okta:248289761001"
    }

    void "#mapper.class.simpleName answers a token without a subject with a failure"() {
        given:
        def claims = new JWTOpenIdClaims(new JWTClaimsSet.Builder().build())

        when:
        def response = Flux.from(mapper.createAuthenticationResponse("provider", new OpenIdTokenResponse(), claims, null)).blockFirst()

        then:
        !response.authenticated

        where:
        mapper << [new GlobalOpenIdAuthenticationMapper(), new OktaAuthenticationMapper()]
    }
}
