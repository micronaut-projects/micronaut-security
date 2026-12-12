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

import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * With {@code legacy-discovery=false}, only servers with metadata are accepted.
 */
class IndieAuthLegacyDiscoveryDisabledTest {

    @Test
    void legacyAuthorizationEndpointIsIgnored() {
        try (IndieWeb web = new IndieWeb();
             IndieAuthApp app = new IndieAuthApp(Map.of("micronaut.security.indieauth.legacy-discovery", false))) {
            IndieWeb.AuthServer authServer = web.authServer("/as/");
            web.html("/legacy/", "<html><head><link rel=\"authorization_endpoint\" href=\"/as/auth\"></head></html>");
            web.profileWithMetadata("/alice/", authServer);

            HttpResponse<?> legacy = app.login(web.url("/legacy/"));
            assertEquals(HttpStatus.SEE_OTHER, legacy.status());
            assertEquals(IndieAuthApp.LOGIN_FAILURE, IndieAuthApp.location(legacy));

            HttpResponse<?> metadata = app.login(web.url("/alice/"));
            assertEquals(HttpStatus.FOUND, metadata.status());
        }
    }
}
