package io.micronaut.security.docs.indieauth

import io.micronaut.context.annotation.Property
import io.micronaut.core.type.Argument
import io.micronaut.http.HttpRequest
import io.micronaut.http.client.HttpClient
import io.micronaut.http.client.annotation.Client
import io.micronaut.test.extensions.spock.annotation.MicronautTest
import jakarta.inject.Inject
import spock.lang.Specification

@Property(name = "spec.name", value = "ClientMetadataControllerTest")
@Property(name = "micronaut.security.authentication", value = "cookie")
@Property(name = "micronaut.security.token.jwt.signatures.secret.generator.secret", value = "test-fixture-not-a-secret-test-fixture-not-a-secret")
@Property(name = "micronaut.security.indieauth.client-id", value = "https://app.example/indieauth/client")
@MicronautTest
class ClientMetadataControllerTest extends Specification {

    private static final Argument<Map<String, Object>> JSON_OBJECT = Argument.mapOf(String, Object)

    @Inject
    @Client("/")
    HttpClient httpClient

    void "the controller serves the client metadata document"() {
        when:
        Map<String, Object> metadata = httpClient.toBlocking().retrieve(HttpRequest.GET("/indieauth/client"), JSON_OBJECT)

        then:
        metadata == [
            client_id    : "https://app.example/indieauth/client",
            client_name  : "Example App",
            client_uri   : "https://app.example/",
            redirect_uris: ["https://app.example/oauth/callback/indieauth"]
        ]
    }

    void "the redirect URIs ignore the host of the request"() {
        when:
        Map<String, Object> metadata = httpClient.toBlocking().retrieve(HttpRequest.GET("/indieauth/client")
            .header("Host", "attacker.example")
            .header("X-Forwarded-Host", "attacker.example"), JSON_OBJECT)

        then:
        metadata.redirect_uris == ["https://app.example/oauth/callback/indieauth"]
    }
}
