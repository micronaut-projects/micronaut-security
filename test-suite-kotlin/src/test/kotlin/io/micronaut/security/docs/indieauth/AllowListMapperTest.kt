package io.micronaut.security.docs.indieauth

import io.micronaut.context.annotation.Property
import io.micronaut.security.authentication.AuthenticationResponse
import io.micronaut.security.indieauth.IndieAuthAuthenticationMapper
import io.micronaut.security.indieauth.IndieAuthProfile
import io.micronaut.test.extensions.junit5.annotation.MicronautTest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import reactor.core.publisher.Mono

@Property(name = "spec.name", value = "AllowListMapperTest")
@Property(name = "app.admins", value = "https://alice.example/")
@MicronautTest(startApplication = false)
internal class AllowListMapperTest {

    @Test
    fun replacesTheDefaultMapper(mapper: IndieAuthAuthenticationMapper) {
        assertInstanceOf(AllowListMapper::class.java, mapper)
    }

    @Test
    fun administratorIsGrantedTheRole(mapper: IndieAuthAuthenticationMapper) {
        val response = map(mapper, "https://alice.example/")
        assertTrue(response.isAuthenticated)
        val authentication = response.authentication.orElseThrow()
        assertEquals("https://alice.example/", authentication.name)
        assertEquals(listOf("ADMIN"), authentication.roles.toList())
        assertEquals(mapOf("oauth2Provider" to "indieauth", "me" to "https://alice.example/"), authentication.attributes)
    }

    @Test
    fun otherUserIsRefused(mapper: IndieAuthAuthenticationMapper) {
        assertRefused(map(mapper, "https://mallory.example/"))
    }

    @Test
    fun lookalikeProfileUrlIsRefused(mapper: IndieAuthAuthenticationMapper) {
        assertRefused(map(mapper, "https://attacker.example/alice.example/"))
        assertRefused(map(mapper, "https://alice.example/evil/"))
    }

    private fun map(mapper: IndieAuthAuthenticationMapper, me: String): AuthenticationResponse =
        Mono.from(mapper.createAuthenticationResponse(IndieAuthProfile(me, null, null), null)).block()!!

    private fun assertRefused(response: AuthenticationResponse) {
        assertFalse(response.isAuthenticated)
        assertEquals("unknown user", response.message.orElseThrow())
    }
}
