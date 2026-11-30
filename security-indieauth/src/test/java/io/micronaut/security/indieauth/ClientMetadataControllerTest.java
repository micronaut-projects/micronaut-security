/*
 * Copyright 2017-2026 original authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.micronaut.security.indieauth;

import io.micronaut.context.annotation.Property;
import io.micronaut.core.type.Argument;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.client.HttpClient;
import io.micronaut.http.client.annotation.Client;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

@Property(name = "spec.name", value = "ClientMetadataControllerTest")
@Property(name = "micronaut.security.authentication", value = "cookie")
@Property(name = "micronaut.security.token.jwt.signatures.secret.generator.secret", value = "test-fixture-not-a-secret-test-fixture-not-a-secret")
@Property(name = "micronaut.security.indieauth.client-id", value = "https://app.example/indieauth/client")
@MicronautTest
class ClientMetadataControllerTest {

    @Inject
    @Client("/")
    HttpClient client;

    @Test
    void clientMetadata() {
        Map<String, Object> metadata = client.toBlocking().retrieve(HttpRequest.GET("/indieauth/client"), Argument.mapOf(String.class, Object.class));
        assertEquals("https://app.example/indieauth/client", metadata.get("client_id"));
        // built from the configured client identifier, never from the Host header of the request
        assertEquals(List.of("https://app.example/oauth/callback/indieauth"), metadata.get("redirect_uris"));
        Map<String, Object> spoofed = client.toBlocking().retrieve(HttpRequest.GET("/indieauth/client")
            .header("Host", "attacker.example").header("X-Forwarded-Host", "attacker.example"), Argument.mapOf(String.class, Object.class));
        assertEquals(List.of("https://app.example/oauth/callback/indieauth"), spoofed.get("redirect_uris"));
    }
}
