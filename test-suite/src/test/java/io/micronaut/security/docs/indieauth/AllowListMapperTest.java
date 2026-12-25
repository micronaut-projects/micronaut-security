package io.micronaut.security.docs.indieauth;

import io.micronaut.context.annotation.Property;
import io.micronaut.security.authentication.Authentication;
import io.micronaut.security.authentication.AuthenticationResponse;
import io.micronaut.security.indieauth.IndieAuthAuthenticationMapper;
import io.micronaut.security.indieauth.IndieAuthProfile;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Property(name = "spec.name", value = "AllowListMapperTest")
@Property(name = "app.admins", value = "https://alice.example/")
@MicronautTest(startApplication = false)
class AllowListMapperTest {

    @Test
    void replacesTheDefaultMapper(IndieAuthAuthenticationMapper mapper) {
        assertInstanceOf(AllowListMapper.class, mapper);
    }

    @Test
    void administratorIsGrantedTheRole(IndieAuthAuthenticationMapper mapper) {
        AuthenticationResponse response = map(mapper, "https://alice.example/");
        assertTrue(response.isAuthenticated());
        Authentication authentication = response.getAuthentication().orElseThrow();
        assertEquals("https://alice.example/", authentication.getName());
        assertEquals(List.of("ADMIN"), List.copyOf(authentication.getRoles()));
        assertEquals(Map.of("oauth2Provider", "indieauth", "me", "https://alice.example/"), authentication.getAttributes());
    }

    @Test
    void otherUserIsRefused(IndieAuthAuthenticationMapper mapper) {
        assertRefused(map(mapper, "https://mallory.example/"));
    }

    @Test
    void lookalikeProfileUrlIsRefused(IndieAuthAuthenticationMapper mapper) {
        assertRefused(map(mapper, "https://attacker.example/alice.example/"));
        assertRefused(map(mapper, "https://alice.example/evil/"));
    }

    private static AuthenticationResponse map(IndieAuthAuthenticationMapper mapper, String me) {
        return Mono.from(mapper.createAuthenticationResponse(new IndieAuthProfile(me, null, null), null)).block();
    }

    private static void assertRefused(AuthenticationResponse response) {
        assertFalse(response.isAuthenticated());
        assertEquals("unknown user", response.getMessage().orElseThrow());
    }
}
