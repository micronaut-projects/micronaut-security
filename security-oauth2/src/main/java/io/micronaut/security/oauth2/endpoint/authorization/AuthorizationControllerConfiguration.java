/*
 * Copyright 2017-2023 original authors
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
package io.micronaut.security.oauth2.endpoint.authorization;

import io.micronaut.security.endpoints.ControllerConfiguration;
import io.micronaut.security.oauth2.endpoint.token.ReactiveTokenController;

import java.util.List;

/**
 * Encapsulates the configuration of {@link AuthorizationController}.
 *
 * @author Sergio del Amo
 * @since 1.0
 */
public interface AuthorizationControllerConfiguration extends ControllerConfiguration {
}
