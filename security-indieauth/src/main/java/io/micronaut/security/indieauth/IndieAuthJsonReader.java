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

import io.micronaut.core.type.Argument;
import io.micronaut.json.JsonMapper;
import jakarta.inject.Singleton;

import java.io.IOException;
import java.util.Map;

/**
 * Reads the JSON objects of metadata documents and authorization endpoint responses.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Singleton
final class IndieAuthJsonReader {

    private static final Argument<Map<String, Object>> JSON_OBJECT = Argument.mapOf(String.class, Object.class);

    private final JsonMapper jsonMapper;

    IndieAuthJsonReader(JsonMapper jsonMapper) {
        this.jsonMapper = jsonMapper;
    }

    /**
     * @param body A JSON object
     * @return The object
     * @throws IndieAuthException If the body is not a JSON object
     */
    Map<String, Object> read(byte[] body) {
        Map<String, Object> json;
        try {
            json = jsonMapper.readValue(body, JSON_OBJECT);
        } catch (IOException | RuntimeException _) {
            json = null;
        }
        if (json == null) {
            throw new IndieAuthException("The response is not a JSON object");
        }
        return json;
    }
}
