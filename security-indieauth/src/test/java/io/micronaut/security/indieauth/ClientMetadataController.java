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

import io.micronaut.context.annotation.Requires;
//tag::clazz[]
import io.micronaut.http.HttpRequest;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.annotation.Produces;
import io.micronaut.http.MediaType;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.indieauth.IndieAuthConfiguration;
import io.micronaut.security.oauth2.url.OauthRouteUrlBuilder;
import io.micronaut.security.rules.SecurityRule;

import java.net.URI;
import java.util.List;
import java.util.Map;

//end::clazz[]
@Requires(property = "spec.name", value = "ClientMetadataControllerTest")
//tag::clazz[]
@Controller("/indieauth/client") // <1>
@Secured(SecurityRule.IS_ANONYMOUS)
class ClientMetadataController {

    private final IndieAuthConfiguration configuration;
    private final OauthRouteUrlBuilder<HttpRequest<?>> oauthRouteUrlBuilder;

    ClientMetadataController(IndieAuthConfiguration configuration,
                             OauthRouteUrlBuilder<HttpRequest<?>> oauthRouteUrlBuilder) {
        this.configuration = configuration;
        this.oauthRouteUrlBuilder = oauthRouteUrlBuilder;
    }

    @Get
    @Produces(MediaType.APPLICATION_JSON)
    Map<String, Object> metadata() {
        URI clientId = URI.create(configuration.getClientId());
        return Map.of(
            "client_id", clientId.toString(), // <2>
            "client_name", "Example App",
            "client_uri", clientId.resolve("/").toString(),
            "redirect_uris", List.of(clientId.resolve(oauthRouteUrlBuilder.buildCallbackUri("indieauth")).toString())); // <3>
    }
}
//end::clazz[]
