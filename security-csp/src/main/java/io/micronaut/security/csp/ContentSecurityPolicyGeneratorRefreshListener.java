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
import io.micronaut.security.csp.conf.ContentSecurityPolicyConfiguration;
import io.micronaut.security.csp.conf.ContentSecurityPolicyConfigurationProperties;
import jakarta.inject.Singleton;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Set;

/**
 * Refreshes the policy snapshot of the default generator or the header mode for an application
 * generator. In-place binding only invokes setters for properties that are still present, so the
 * built-in settings need fresh instances.
 */
@Requires(beans = ContentSecurityPolicyGenerator.class)
@Singleton
@Internal
public final class ContentSecurityPolicyGeneratorRefreshListener implements RefreshEventListener {
    private static final Logger LOG = LoggerFactory.getLogger(ContentSecurityPolicyGeneratorRefreshListener.class);
    private final BeanContext context;
    private final ContentSecurityPolicyGenerator generator;
    private final ContentSecurityPolicyConfiguration configuration;
    private final BooleanPropertiesCheck booleanPropertiesCheck;
    private volatile boolean reportOnly;

    /**
     * Creates the listener.
     *
     * @param context the context with the refreshed property sources
     * @param generator the active generator
     * @param configuration the header mode for an application generator
     * @param booleanPropertiesCheck rejects a refreshed setting that is not a boolean
     */
    ContentSecurityPolicyGeneratorRefreshListener(BeanContext context,
                                                  ContentSecurityPolicyGenerator generator,
                                                  ContentSecurityPolicyConfiguration configuration,
                                                  BooleanPropertiesCheck booleanPropertiesCheck) {
        this.context = context;
        this.generator = generator;
        this.configuration = generator instanceof DefaultContentSecurityPolicyGenerator defaultGenerator
            ? defaultGenerator.getCspConfiguration() : configuration;
        this.booleanPropertiesCheck = booleanPropertiesCheck;
        this.reportOnly = this.configuration.isReportOnly();
    }

    /**
     * The default generator supplies its own mode with the policy. For other generators, keep
     * the last validated mode while the context rebinds its mutable configuration in place.
     *
     * @return whether the active policy only reports violations
     */
    public boolean isReportOnly() {
        if (generator instanceof DefaultContentSecurityPolicyGenerator defaultGenerator) {
            return defaultGenerator.isReportOnly();
        }
        return configuration instanceof ContentSecurityPolicyConfigurationProperties ? reportOnly : configuration.isReportOnly();
    }

    @Override
    public Set<String> getObservedConfigurationPrefixes() {
        return Set.of(ContentSecurityPolicyConfigurationProperties.PREFIX);
    }

    @Override
    public void onApplicationEvent(RefreshEvent event) {
        try {
            booleanPropertiesCheck.check();
            ContentSecurityPolicyConfiguration refreshed = configuration;
            if (configuration instanceof ContentSecurityPolicyConfigurationProperties && context.findBeanRegistration(configuration).isPresent()) {
                refreshed = context.createBean(ContentSecurityPolicyConfigurationProperties.class);
            }
            if (generator instanceof DefaultContentSecurityPolicyGenerator defaultGenerator) {
                defaultGenerator.refresh(refreshed, defaultGenerator.getDirectiveConfigurations().rebind(context));
            } else {
                reportOnly = refreshed.isReportOnly();
            }
        } catch (ConfigurationException | BeanContextException e) {
            LOG.error("Keeping the previous Content Security Policy because the refreshed configuration is invalid: {}", e.getMessage());
        }
    }
}
