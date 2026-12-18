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
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.MediaType;
import io.micronaut.http.annotation.Body;
import io.micronaut.http.annotation.Consumes;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.annotation.Post;
import io.micronaut.http.annotation.Produces;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.rules.SecurityRule;
import org.reactivestreams.Publisher;
import reactor.core.publisher.Mono;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * The web of the tests: profile pages, metadata documents and authorization endpoints, registered by each test.
 */
@Requires(property = "spec.name", value = IndieWeb.SPEC_NAME)
@Secured(SecurityRule.IS_ANONYMOUS)
@Controller
class IndieWebController {

    final Map<String, Handler> routes = new ConcurrentHashMap<>();
    final List<String> requests = new CopyOnWriteArrayList<>();

    void reset() {
        routes.clear();
        requests.clear();
    }

    @Get("/{+path}")
    @Produces(MediaType.ALL)
    Publisher<HttpResponse<?>> get(String path, HttpRequest<?> request) {
        return handle(request, Map.of());
    }

    @Post("/{+path}")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    @Produces(MediaType.ALL)
    Publisher<HttpResponse<?>> post(String path, HttpRequest<?> request, @Body Map<String, String> form) {
        return handle(request, form);
    }

    private Publisher<HttpResponse<?>> handle(HttpRequest<?> request, Map<String, String> form) {
        String key = request.getMethodName() + " " + request.getPath();
        requests.add(key);
        Handler handler = routes.get(key);
        if (handler == null) {
            return Mono.just(HttpResponse.notFound());
        }
        return handler.handle(request, form);
    }

    @FunctionalInterface
    interface Handler {
        Publisher<HttpResponse<?>> handle(HttpRequest<?> request, Map<String, String> form);
    }
}
