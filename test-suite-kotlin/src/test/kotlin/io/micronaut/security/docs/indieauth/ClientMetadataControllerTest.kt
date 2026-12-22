package io.micronaut.security.docs.indieauth

import io.micronaut.context.annotation.Property
import io.micronaut.core.type.Argument
import io.micronaut.http.HttpRequest
import io.micronaut.http.client.HttpClient
import io.micronaut.http.client.annotation.Client
import io.micronaut.test.extensions.junit5.annotation.MicronautTest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

@Property(name = "spec.name", value = "ClientMetadataControllerTest")
@Property(name = "micronaut.security.authentication", value = "cookie")
@Property(name = "micronaut.security.token.jwt.signatures.secret.generator.secret", value = "test-fixture-not-a-secret-test-fixture-not-a-secret")
@Property(name = "micronaut.security.indieauth.client-id", value = "https://app.example/indieauth/client")
@MicronautTest
internal class ClientMetadataControllerTest {

    @Test
    fun clientMetadata(@Client("/") httpClient: HttpClient) {
        val metadata = httpClient.toBlocking().retrieve(HttpRequest.GET<Any>("/indieauth/client"), JSON_OBJECT)
        assertEquals(mapOf(
            "client_id" to "https://app.example/indieauth/client",
            "client_name" to "Example App",
            "client_uri" to "https://app.example/",
            "redirect_uris" to listOf("https://app.example/oauth/callback/indieauth")), metadata)
    }

    @Test
    fun redirectUrisIgnoreTheHostOfTheRequest(@Client("/") httpClient: HttpClient) {
        val metadata = httpClient.toBlocking().retrieve(HttpRequest.GET<Any>("/indieauth/client")
            .header("Host", "attacker.example")
            .header("X-Forwarded-Host", "attacker.example"), JSON_OBJECT)
        assertEquals(listOf("https://app.example/oauth/callback/indieauth"), metadata["redirect_uris"])
    }

    companion object {
        private val JSON_OBJECT: Argument<Map<String, Any>> = Argument.mapOf(String::class.java, Any::class.java)
    }
}
