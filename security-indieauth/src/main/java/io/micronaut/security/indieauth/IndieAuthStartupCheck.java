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

import io.micronaut.context.BeanContext;
import io.micronaut.context.event.ApplicationEventListener;
import io.micronaut.context.event.StartupEvent;
import jakarta.inject.Singleton;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Reports at startup the configurations in which IndieAuth sign-in cannot work, so that missing routes or failing
 * sign-ins are not mistaken for authentication failures: no client identifier, an authentication mode without a
 * redirecting login handler, or missing state, PKCE or request persistence. It also warns about each development
 * option that switches a protection off. It logs and never fails the startup.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Singleton
final class IndieAuthStartupCheck implements ApplicationEventListener<StartupEvent> {

    private static final Logger LOG = LoggerFactory.getLogger(IndieAuthStartupCheck.class);

    private final IndieAuthConfiguration configuration;
    private final BeanContext beanContext;

    IndieAuthStartupCheck(IndieAuthConfiguration configuration, BeanContext beanContext) {
        this.configuration = configuration;
        this.beanContext = beanContext;
    }

    @Override
    public void onApplicationEvent(StartupEvent event) {
        warnIfSet(configuration.isAllowHttp(), "allow-http", "profile URLs, metadata and endpoints may use http");
        warnIfSet(configuration.isAllowPrivateAddresses(), "allow-private-addresses",
            "anonymous users can make the application send requests to loopback, private and cloud metadata addresses");
        warnIfSet(configuration.isAllowPort(), "allow-port", "profile URLs may contain a port");
        if (configuration.getClientId() == null) {
            LOG.warn("IndieAuth is enabled but {}.client-id is not set: the IndieAuth login and callback routes are not registered", IndieAuthConfiguration.PREFIX);
            return;
        }
        beanContext.findBean(IndieAuthClient.class).ifPresentOrElse(
            client -> {
                String missing = client.missingPrerequisite();
                if (missing != null) {
                    LOG.error("Every IndieAuth sign-in fails: {}", missing);
                }
            },
            () -> LOG.warn("The IndieAuth login and callback routes are not registered: IndieAuth needs micronaut.security.authentication set to cookie or session"));
    }

    private static void warnIfSet(boolean set, String property, String consequence) {
        if (set) {
            LOG.warn("{}.{} is set: {}. Set it for development only", IndieAuthConfiguration.PREFIX, property, consequence);
        }
    }
}
