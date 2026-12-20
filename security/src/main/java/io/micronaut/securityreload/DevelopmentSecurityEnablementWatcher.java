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
package io.micronaut.securityreload;

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.BeanContext;
import io.micronaut.context.WatchableBeanContext;
import io.micronaut.context.annotation.Context;
import io.micronaut.context.env.DevelopmentActive;
import io.micronaut.context.watch.ReloadingConfigurationWatcher;
import io.micronaut.core.annotation.Internal;
import io.micronaut.security.config.SecurityConfigurationProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Asks the development runtime for a restart when security is enabled or disabled as a whole. Enabling or disabling
 * it adds or removes every security bean, and the security filter route with them, which only a new context does.
 *
 * <p>It lives outside {@code io.micronaut.security}: the package condition there removes every bean beneath it,
 * the development reloader of the security filter included, when the context starts with security disabled, so
 * nothing there could see security being enabled. It exists only in development mode, so nothing of it is on the
 * path of a request.</p>
 *
 * @author graemerocher
 * @since 5.6.0
 */
@Internal
@Context
@DevelopmentActive
final class DevelopmentSecurityEnablementWatcher {

    private static final String ENABLED = SecurityConfigurationProperties.PREFIX + ".enabled";

    private static final Logger LOG = LoggerFactory.getLogger(DevelopmentSecurityEnablementWatcher.class);

    /**
     * @param beanContext The context, watched when it can be
     */
    // the watch lives as long as this bean: the context closes it when it destroys it
    @SuppressWarnings("resource")
    DevelopmentSecurityEnablementWatcher(BeanContext beanContext) {
        if (beanContext instanceof WatchableBeanContext watchable && beanContext instanceof ApplicationContext context) {
            boolean enabled = enabled(context);
            watchable.configuration(SecurityConfigurationProperties.PREFIX).watchReloading(change -> {
                if (enabled(context) == enabled) {
                    return ReloadingConfigurationWatcher.Outcome.IGNORED;
                }
                LOG.debug("Security was enabled or disabled: a restart applies it");
                return ReloadingConfigurationWatcher.Outcome.REQUIRES_RESTART;
            });
        }
    }

    private static boolean enabled(ApplicationContext context) {
        return context.getEnvironment().getProperty(ENABLED, Boolean.class).orElse(true);
    }
}
