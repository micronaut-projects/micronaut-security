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
package io.micronaut.security.csp;

import io.micronaut.context.BeanContext;
import io.micronaut.context.annotation.Requires;
import io.micronaut.context.exceptions.BeanContextException;
import io.micronaut.context.exceptions.ConfigurationException;
import io.micronaut.core.annotation.Internal;
import io.micronaut.runtime.context.scope.refresh.RefreshEvent;
import io.micronaut.runtime.context.scope.refresh.RefreshEventListener;
import io.micronaut.security.csp.conf.ContentSecurityPolicyConfigurationProperties;
import jakarta.inject.Singleton;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Set;

/**
 * Rebuilds the cached directives of {@link DefaultContentSecurityPolicyGenerator} when the
 * {@code micronaut.security.csp} configuration is refreshed. In-place binding only invokes setters
 * for properties that are still present, so the built-in settings need fresh instances.
 */
@Requires(beans = DefaultContentSecurityPolicyGenerator.class)
@Singleton
@Internal
final class ContentSecurityPolicyGeneratorRefreshListener implements RefreshEventListener {
    private static final Logger LOG = LoggerFactory.getLogger(ContentSecurityPolicyGeneratorRefreshListener.class);
    private final BeanContext context;
    private final DefaultContentSecurityPolicyGenerator generator;
    private final BooleanPropertiesCheck booleanPropertiesCheck;

    /**
     * Creates the listener.
     *
     * @param context the context with the refreshed property sources
     * @param generator the generator whose cached directives are rebuilt
     * @param booleanPropertiesCheck rejects a refreshed setting that is not a boolean
     */
    ContentSecurityPolicyGeneratorRefreshListener(BeanContext context,
                                                  DefaultContentSecurityPolicyGenerator generator,
                                                  BooleanPropertiesCheck booleanPropertiesCheck) {
        this.context = context;
        this.generator = generator;
        this.booleanPropertiesCheck = booleanPropertiesCheck;
    }

    @Override
    public Set<String> getObservedConfigurationPrefixes() {
        return Set.of(ContentSecurityPolicyConfigurationProperties.PREFIX);
    }

    @Override
    public void onApplicationEvent(RefreshEvent event) {
        try {
            booleanPropertiesCheck.check();
            var configuration = generator.getCspConfiguration();
            if (configuration instanceof ContentSecurityPolicyConfigurationProperties) {
                configuration = context.createBean(ContentSecurityPolicyConfigurationProperties.class);
            }
            generator.refresh(configuration, generator.getDirectiveConfigurations().rebind(context));
        } catch (ConfigurationException | BeanContextException e) {
            LOG.error("Keeping the previous Content Security Policy because the refreshed configuration is invalid: {}", e.getMessage());
        }
    }
}
