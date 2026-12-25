package io.micronaut.security.docs.indieauth

import io.micronaut.context.annotation.Property
import io.micronaut.security.authentication.AuthenticationResponse
import io.micronaut.security.indieauth.IndieAuthAuthenticationMapper
import io.micronaut.security.indieauth.IndieAuthProfile
import io.micronaut.test.extensions.spock.annotation.MicronautTest
import jakarta.inject.Inject
import reactor.core.publisher.Mono
import spock.lang.Specification

@Property(name = "spec.name", value = "AllowListMapperTest")
@Property(name = "app.admins", value = "https://alice.example/")
@MicronautTest(startApplication = false)
class AllowListMapperTest extends Specification {

    @Inject
    IndieAuthAuthenticationMapper mapper

    void "the mapper replaces the default mapper"() {
        expect:
        mapper instanceof AllowListMapper
    }

    void "an administrator is granted the role"() {
        when:
        AuthenticationResponse response = map("https://alice.example/")

        then:
        response.authenticated
        response.authentication.get().name == "https://alice.example/"
        response.authentication.get().roles as List == ["ADMIN"]
        response.authentication.get().attributes == [oauth2Provider: "indieauth", me: "https://alice.example/"]
    }

    void "#me is refused"(String me) {
        when:
        AuthenticationResponse response = map(me)

        then:
        !response.authenticated
        response.message.get() == "unknown user"

        where:
        me << ["https://mallory.example/", "https://attacker.example/alice.example/", "https://alice.example/evil/"]
    }

    private AuthenticationResponse map(String me) {
        Mono.from(mapper.createAuthenticationResponse(new IndieAuthProfile(me, null, null), null)).block()
    }
}
