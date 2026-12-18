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

import io.micronaut.scheduling.TaskExecutors;
import jakarta.inject.Named;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Scheduler;
import reactor.core.scheduler.Schedulers;

import java.net.URI;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;

/**
 * Redeems an authorization code at the authorization endpoint for the profile URL of the user, as described in
 * <a href="https://indieauth.spec.indieweb.org/#redeeming-the-authorization-code">section 5.3</a> of IndieAuth.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Singleton
final class IndieAuthCodeRedeemer {

    private static final String ME = "me";
    private static final String PROFILE = "profile";
    private static final List<String> PROFILE_PROPERTIES = List.of("name", "url", "photo", "email");

    private final IndieAuthHttpClient httpClient;
    private final IndieAuthJsonReader jsonReader;
    private final Scheduler scheduler;

    IndieAuthCodeRedeemer(IndieAuthHttpClient httpClient,
                          IndieAuthJsonReader jsonReader,
                          @Named(TaskExecutors.BLOCKING) ExecutorService blockingExecutor) {
        this.httpClient = httpClient;
        this.jsonReader = jsonReader;
        this.scheduler = Schedulers.fromExecutorService(blockingExecutor);
    }

    /**
     * @param authorizationEndpoint The authorization endpoint
     * @param form The parameters of the request: grant type, code, client identifier, redirect URI and code verifier
     * @return The profile URL returned by the authorization server, and its profile information
     */
    Mono<Redemption> redeem(URI authorizationEndpoint, Map<String, String> form) {
        return httpClient.postForm(authorizationEndpoint, form)
            .publishOn(scheduler)
            .map(body -> {
                Map<String, Object> json = jsonReader.read(body);
                if (!(json.get(ME) instanceof String me)) {
                    throw new IndieAuthException("The authorization endpoint returned no profile URL");
                }
                return new Redemption(me, profile(json.get(PROFILE)));
            });
    }

    /**
     * @param value The profile object of the response
     * @return The string properties of the profile the module knows, or {@code null} if there are none
     */
    private static @Nullable Map<String, String> profile(@Nullable Object value) {
        if (!(value instanceof Map<?, ?> profile)) {
            return null;
        }
        Map<String, String> result = new LinkedHashMap<>();
        for (String property : PROFILE_PROPERTIES) {
            if (profile.get(property) instanceof String propertyValue) {
                result.put(property, propertyValue);
            }
        }
        return result.isEmpty() ? null : Map.copyOf(result);
    }

    /**
     * The response of the authorization endpoint.
     *
     * @param me The profile URL, as returned
     * @param profile The profile information, or {@code null}
     */
    record Redemption(String me, @Nullable Map<String, String> profile) {
    }
}
