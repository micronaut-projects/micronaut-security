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

import io.micronaut.context.ApplicationContext;
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.MediaType;
import io.micronaut.http.uri.UriBuilder;
import io.micronaut.runtime.server.EmbeddedServer;
import reactor.core.publisher.Mono;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * A second embedded server that plays the user's website and IndieAuth authorization servers.
 */
final class IndieWeb implements AutoCloseable {

    static final String SPEC_NAME = "IndieWeb";

    private final EmbeddedServer server;
    final IndieWebController controller;

    IndieWeb() {
        // without client-id, the fixture has no IndieAuth client
        server = ApplicationContext.run(EmbeddedServer.class, Map.of("spec.name", SPEC_NAME));
        controller = server.getApplicationContext().getBean(IndieWebController.class);
    }

    /**
     * @param path A path
     * @return The absolute URL of the path, with the host localhost
     */
    String url(String path) {
        return "http://localhost:" + server.getPort() + path;
    }

    void reset() {
        controller.reset();
    }

    /**
     * Number of requests received for a method and path, e.g. {@code GET /alice/}.
     */
    long requests(String methodAndPath) {
        return controller.requests.stream().filter(methodAndPath::equals).count();
    }

    void route(String method, String path, IndieWebController.Handler handler) {
        controller.routes.put(method + " " + path, handler);
    }

    void html(String path, String html) {
        html(path, html, Map.of());
    }

    void html(String path, String html, Map<String, String> headers) {
        route("GET", path, (request, form) -> {
            var response = HttpResponse.ok(html).contentType(MediaType.TEXT_HTML_TYPE);
            headers.forEach(response::header);
            return Mono.just(response);
        });
    }

    void redirect(String path, String location) {
        route("GET", path, (request, form) -> Mono.just(HttpResponse.status(io.micronaut.http.HttpStatus.FOUND).header(HttpHeaders.LOCATION, location)));
    }

    void json(String path, String json) {
        route("GET", path, (request, form) -> Mono.just(HttpResponse.ok(json).contentType(MediaType.APPLICATION_JSON_TYPE)));
    }

    /**
     * A profile page that declares a metadata document.
     */
    void profileWithMetadata(String path, AuthServer authServer) {
        html(path, "<!doctype html><html><head><link rel=\"indieauth-metadata\" href=\"" + authServer.metadataUrl() + "\"></head><body>" + path + "</body></html>");
    }

    /**
     * Registers an authorization server with its metadata document under a prefix such as {@code /as/}.
     */
    AuthServer authServer(String prefix) {
        AuthServer authServer = new AuthServer(prefix);
        json(prefix + "metadata", authServer.metadata());
        route("GET", prefix + "auth", authServer::authorize);
        route("POST", prefix + "auth", authServer::redeem);
        return authServer;
    }

    @Override
    public void close() {
        server.close();
    }

    /**
     * An authorization server: the authorization endpoint redirects back to the client with a code, and redeems the
     * code after checking the client, the redirect URI and the PKCE verifier.
     */
    final class AuthServer {
        final String prefix;
        final Map<String, Map<String, String>> codes = new ConcurrentHashMap<>();
        volatile Map<String, String> lastAuthorization = Map.of();
        volatile Map<String, String> lastRedemption = Map.of();
        /** The me returned by the redemption, or null to return the me of the authorization request. */
        volatile String me;
        volatile Map<String, Object> profile;
        /** Whether any code is redeemed without checks, as an attacker's server would. */
        volatile boolean acceptAnyCode;
        /** A raw redemption response body, which replaces the JSON response. */
        volatile String redemptionBody;

        AuthServer(String prefix) {
            this.prefix = prefix;
        }

        String issuer() {
            return url(prefix);
        }

        String metadataUrl() {
            return url(prefix + "metadata");
        }

        String authorizationEndpoint() {
            return url(prefix + "auth");
        }

        String metadata() {
            return "{\"issuer\":\"" + issuer() + "\",\"authorization_endpoint\":\"" + authorizationEndpoint()
                + "\",\"token_endpoint\":\"" + url(prefix + "token") + "\",\"code_challenge_methods_supported\":[\"S256\"]}";
        }

        HttpResponse<?> authorizeResponse(HttpRequest<?> request) {
            Map<String, String> parameters = new HashMap<>();
            request.getParameters().forEach((name, values) -> parameters.put(name, values.getFirst()));
            lastAuthorization = parameters;
            String code = "code-" + UUID.randomUUID();
            codes.put(code, parameters);
            URI location = UriBuilder.of(parameters.get("redirect_uri"))
                .queryParam("code", code)
                .queryParam("state", parameters.get("state"))
                .queryParam("iss", issuer())
                .build();
            return HttpResponse.status(io.micronaut.http.HttpStatus.FOUND).header(HttpHeaders.LOCATION, location.toString());
        }

        Mono<HttpResponse<?>> authorize(HttpRequest<?> request, Map<String, String> form) {
            return Mono.just(authorizeResponse(request));
        }

        Mono<HttpResponse<?>> redeem(HttpRequest<?> request, Map<String, String> form) {
            lastRedemption = form;
            Map<String, String> authorization = codes.remove(form.getOrDefault("code", ""));
            if (acceptAnyCode) {
                return Mono.just(HttpResponse.ok(Map.of("me", me)).contentType(MediaType.APPLICATION_JSON_TYPE));
            }
            if (authorization == null
                || !"authorization_code".equals(form.get("grant_type"))
                || !authorization.get("client_id").equals(form.get("client_id"))
                || !authorization.get("redirect_uri").equals(form.get("redirect_uri"))
                || !authorization.get("code_challenge").equals(s256(form.getOrDefault("code_verifier", "")))) {
                return Mono.just(HttpResponse.badRequest("{\"error\":\"invalid_grant\"}").contentType(MediaType.APPLICATION_JSON_TYPE));
            }
            if (redemptionBody != null) {
                return Mono.just(HttpResponse.ok(redemptionBody).contentType(MediaType.APPLICATION_JSON_TYPE));
            }
            Map<String, Object> body = new HashMap<>();
            body.put("me", me != null ? me : authorization.get("me"));
            if (profile != null) {
                body.put("profile", profile);
            }
            return Mono.just(HttpResponse.ok(body).contentType(MediaType.APPLICATION_JSON_TYPE));
        }
    }

    static String s256(String verifier) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
