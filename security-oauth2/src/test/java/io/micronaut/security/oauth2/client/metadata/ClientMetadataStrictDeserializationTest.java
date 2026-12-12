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
package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.context.annotation.Property;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.util.StringUtils;
import io.micronaut.http.MediaType;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.json.JsonMapper;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.oauth2.client.metadata.InvalidClientMetadataException.Reason;
import io.micronaut.security.oauth2.metadata.ProtectedResourceMetadata;
import io.micronaut.security.rules.SecurityRule;
import io.micronaut.test.extensions.junit5.annotation.MicronautTest;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * An application which does not ignore unknown properties when it reads JSON still reads client metadata documents with
 * properties {@link ClientMetadata} does not model, such as language-tagged values (RFC 7591, Section 2.2).
 */
@Property(name = "spec.name", value = "ClientMetadataStrictDeserializationTest")
@Property(name = "micronaut.serde.deserialization.ignore-unknown", value = StringUtils.FALSE)
@Property(name = "micronaut.security.oauth2.client-metadata.allow-http", value = StringUtils.TRUE)
@Property(name = "micronaut.security.oauth2.client-metadata.allow-custom-ports", value = StringUtils.TRUE)
@Property(name = "micronaut.security.oauth2.client-metadata.allow-loopback", value = StringUtils.TRUE)
@Property(name = "micronaut.server.host", value = "localhost")
@Property(name = "test.loopback-server", value = "127.0.0.1,::1")
@MicronautTest
class ClientMetadataStrictDeserializationTest {

    private static final String TAGGED_PATH = "/oauth/tagged";
    private static final String TAGGED_SECRET_PATH = "/oauth/tagged-secret";

    @Test
    void theApplicationDoesNotIgnoreUnknownProperties(JsonMapper jsonMapper) {
        assertThrows(Exception.class, () -> jsonMapper.readValue("{\"resource\":\"https://example.org\",\"fixture_unknown\":1}", ProtectedResourceMetadata.class));
    }

    @Test
    void readsLanguageTaggedAndExtensionProperties(EmbeddedServer server, ReactiveClientMetadataHttpClient client, ClientMetadataHttpClient blockingClient) {
        String clientId = server.getURL() + TAGGED_PATH;
        for (ClientMetadata metadata : List.of(Mono.from(client.clientMetadata(clientId)).block(), blockingClient.clientMetadata(clientId))) {
            assertEquals(clientId, metadata.clientId());
            assertEquals("My client", metadata.clientName());
            assertNull(metadata.tosUri());
        }
    }

    @Test
    void checksTheLanguageTaggedVariantsOfTheCheckedProperties(EmbeddedServer server, ReactiveClientMetadataHttpClient client, ClientMetadataHttpClient blockingClient) {
        String clientId = server.getURL() + TAGGED_SECRET_PATH;
        assertEquals(Reason.SHARED_SECRET, assertThrows(InvalidClientMetadataException.class, () -> Mono.from(client.clientMetadata(clientId)).block()).getReason());
        assertEquals(Reason.SHARED_SECRET, assertThrows(InvalidClientMetadataException.class, () -> blockingClient.clientMetadata(clientId)).getReason());
    }

    @Requires(property = "spec.name", value = "ClientMetadataStrictDeserializationTest")
    @Controller
    static class TaggedController {

        private final EmbeddedServer embeddedServer;

        TaggedController(EmbeddedServer embeddedServer) {
            this.embeddedServer = embeddedServer;
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get(value = TAGGED_PATH, produces = MediaType.APPLICATION_JSON)
        String tagged() {
            return "{\"client_id\":\"" + embeddedServer.getURL() + TAGGED_PATH + "\",\"client_name\":\"My client\",\"client_name#fr\":\"Mon client\","
                + "\"tos_uri#ja-Jpan-JP\":\"https://example.org/ja\",\"x_extension\":{\"a\":[1]}}";
        }

        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get(value = TAGGED_SECRET_PATH, produces = MediaType.APPLICATION_JSON)
        String taggedSecret() {
            return "{\"client_id\":\"" + embeddedServer.getURL() + TAGGED_SECRET_PATH + "\",\"token_endpoint_auth_method#fr\":\"client_secret_basic\"}";
        }
    }
}
