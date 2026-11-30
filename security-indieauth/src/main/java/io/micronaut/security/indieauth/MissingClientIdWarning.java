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
import io.micronaut.context.event.ApplicationEventListener;
import io.micronaut.context.event.StartupEvent;
import jakarta.inject.Singleton;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Warns at startup that the IndieAuth routes are not registered because the client identifier is missing, so that
 * the missing routes are not mistaken for an authentication failure.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Singleton
@Requires(missingProperty = IndieAuthConfiguration.PREFIX + ".client-id")
final class MissingClientIdWarning implements ApplicationEventListener<StartupEvent> {

    private static final Logger LOG = LoggerFactory.getLogger(MissingClientIdWarning.class);

    @Override
    public void onApplicationEvent(StartupEvent event) {
        LOG.warn("IndieAuth is enabled but {}.client-id is not set: the IndieAuth login and callback routes are not registered", IndieAuthConfiguration.PREFIX);
    }
}
