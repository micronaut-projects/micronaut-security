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

import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Requires;
import io.micronaut.context.env.PropertySource;
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.client.HttpClient;
import io.micronaut.runtime.context.scope.refresh.RefreshEvent;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.security.csp.conf.ContentSecurityPolicyConfiguration;
import io.micronaut.security.csp.conf.ContentSecurityPolicyConfigurationProperties;
import io.micronaut.security.csp.conf.ContentSecurityPolicyDirectiveConfigurations;
import io.micronaut.security.csp.conf.scriptsrc.ScriptSrcConfiguration;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static io.micronaut.security.csp.ContentSecurityPolicyDirectiveNames.DEFAULT_SRC;
import static io.micronaut.security.csp.ContentSecurityPolicyDirectiveNames.IMG_SRC;
import static io.micronaut.security.csp.ContentSecurityPolicyKeywords.QUOTED_SELF;

/**
 * Verifies the two documented ways of customizing the policy: subclassing
 * {@link DefaultContentSecurityPolicyGenerator} and replacing the generator bean.
 */
class CustomGeneratorBeanTest {

    @Test
    void subclassBeanReplacesTheDefaultGenerator() {
        try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, Map.of("spec.name", "SubclassGenerator",
                "micronaut.security.csp.script-src.self", true));
             HttpClient httpClient = server.getApplicationContext().createBean(HttpClient.class, server.getURL())) {
            assertInstanceOf(ImgSrcSelfGenerator.class, server.getApplicationContext().getBean(ContentSecurityPolicyGenerator.class));

            HttpResponse<String> response = httpClient.toBlocking().exchange(HttpRequest.GET("/custom-generator"), String.class);
            ContentSecurityPolicy policy = ContentSecurityPolicy.of(response);

            assertEquals(new ContentSecurityPolicyDirective(ContentSecurityPolicyDirectiveNames.IMG_SRC, "'self'"), policy.imgSrc());
            assertEquals(new ContentSecurityPolicyDirective(ContentSecurityPolicyDirectiveNames.DEFAULT_SRC, "'none'"), policy.defaultSrc());
            assertEquals(new ContentSecurityPolicyDirective(ContentSecurityPolicyDirectiveNames.SCRIPT_SRC, "'self'"), policy.scriptSrc(),
                "directive configuration must keep applying to a subclass bean");
        }
    }

    @Test
    void customGeneratorBeanReplacesTheDefaultGenerator() {
        try (EmbeddedServer server = ApplicationContext.run(EmbeddedServer.class, Map.of("spec.name", "CustomGenerator"));
             HttpClient httpClient = server.getApplicationContext().createBean(HttpClient.class, server.getURL())) {
            HttpResponse<String> response = httpClient.toBlocking().exchange(HttpRequest.GET("/custom-generator"), String.class);

            assertEquals("default-src 'self'", response.header(HttpHeaders.CONTENT_SECURITY_POLICY));
        }
    }

    @Test
    void refreshPreservesProgrammaticSettingsEvenWhenTheirTypesMatchTheConfigurationBeans() {
        Map<String, Object> properties = new HashMap<>(Map.of(
            "spec.name", "BuilderGenerator",
            "micronaut.security.csp.img-src.self", true,
            "micronaut.security.csp.script-src.self", true,
            "micronaut.security.csp.report-only", true));
        try (ApplicationContext context = ApplicationContext.builder().propertySources(PropertySource.of("refreshable", properties)).start()) {
            BuilderGenerator generator = context.getBean(BuilderGenerator.class);
            ContentSecurityPolicy before = generator.contentSecurityPolicy(HttpRequest.GET("/"));
            assertEquals("img-src 'none'", before.imgSrc().toHeaderValue());
            assertEquals("script-src 'self'", before.scriptSrc().toHeaderValue());
            assertFalse(generator.isReportOnly());

            properties.put("micronaut.security.csp.font-src.self", true);
            context.publishEvent(new RefreshEvent(context.getEnvironment().refreshAndDiff()));

            assertEquals(before.toHeaderValue(), generator.contentSecurityPolicy(HttpRequest.GET("/")).toHeaderValue());
            assertFalse(generator.isReportOnly());

            properties.remove("micronaut.security.csp.script-src.self");
            context.publishEvent(new RefreshEvent(context.getEnvironment().refreshAndDiff()));

            ContentSecurityPolicy after = generator.contentSecurityPolicy(HttpRequest.GET("/"));
            assertEquals("script-src 'none'", after.scriptSrc().toHeaderValue(), "the injected directive still refreshes");
            assertEquals("img-src 'none'", after.imgSrc().toHeaderValue(), "the builder default stays independent of the environment");
            assertFalse(generator.isReportOnly(), "the programmatic root settings also stay independent");
        }
    }

    @Test
    void removingReportOnlyRestoresEnforcementForACustomGenerator() {
        Map<String, Object> properties = new HashMap<>(Map.of(
            "spec.name", "CustomGenerator",
            "micronaut.security.csp.report-only", true));
        try (ApplicationContext context = ApplicationContext.builder().propertySources(PropertySource.of("refreshable", properties)).start();
             EmbeddedServer server = context.getBean(EmbeddedServer.class).start();
             HttpClient httpClient = context.createBean(HttpClient.class, server.getURL())) {
            HttpResponse<String> before = httpClient.toBlocking().exchange(HttpRequest.GET("/custom-generator"), String.class);
            assertEquals("default-src 'self'", before.header(HttpHeaders.CONTENT_SECURITY_POLICY_REPORT_ONLY));
            assertNull(before.header(HttpHeaders.CONTENT_SECURITY_POLICY));

            properties.remove("micronaut.security.csp.report-only");
            context.publishEvent(new RefreshEvent(context.getEnvironment().refreshAndDiff()));

            HttpResponse<String> after = httpClient.toBlocking().exchange(HttpRequest.GET("/custom-generator"), String.class);
            assertEquals("default-src 'self'", after.header(HttpHeaders.CONTENT_SECURITY_POLICY));
            assertNull(after.header(HttpHeaders.CONTENT_SECURITY_POLICY_REPORT_ONLY));

            properties.put("micronaut.security.csp.report-only", true);
            context.publishEvent(new RefreshEvent(context.getEnvironment().refreshAndDiff()));
            HttpResponse<String> restored = httpClient.toBlocking().exchange(HttpRequest.GET("/custom-generator"), String.class);
            assertEquals("default-src 'self'", restored.header(HttpHeaders.CONTENT_SECURITY_POLICY_REPORT_ONLY));
            assertNull(restored.header(HttpHeaders.CONTENT_SECURITY_POLICY));

            properties.put("micronaut.security.csp.report-only", "ture");
            context.publishEvent(new RefreshEvent(context.getEnvironment().refreshAndDiff()));
            HttpResponse<String> rejected = httpClient.toBlocking().exchange(HttpRequest.GET("/custom-generator"), String.class);
            assertEquals("default-src 'self'", rejected.header(HttpHeaders.CONTENT_SECURITY_POLICY_REPORT_ONLY));
            assertNull(rejected.header(HttpHeaders.CONTENT_SECURITY_POLICY));
        }
    }

    @Requires(property = "spec.name", value = "BuilderGenerator")
    @Singleton
    static class BuilderGenerator extends DefaultContentSecurityPolicyGenerator {
        BuilderGenerator(ScriptSrcConfiguration scriptSrc) {
            super(new ContentSecurityPolicyConfigurationProperties(), ContentSecurityPolicyDirectiveConfigurations.builder()
                .scriptSrc(scriptSrc)
                .build());
        }
    }

    @Requires(property = "spec.name", value = "SubclassGenerator")
    @Singleton
    static class ImgSrcSelfGenerator extends DefaultContentSecurityPolicyGenerator {
        ImgSrcSelfGenerator(ContentSecurityPolicyConfiguration cspConfiguration,
                            ContentSecurityPolicyDirectiveConfigurations directiveConfigurations) {
            super(cspConfiguration, directiveConfigurations);
        }

        @Override
        protected @Nullable ContentSecurityPolicyDirective imgSrc() {
            return new ContentSecurityPolicyDirective(IMG_SRC, QUOTED_SELF);
        }
    }

    @Requires(property = "spec.name", value = "CustomGenerator")
    @Singleton
    static class SelfOnlyGenerator implements ContentSecurityPolicyGenerator {
        @Override
        public ContentSecurityPolicy contentSecurityPolicy(HttpRequest<?> request) {
            return new ContentSecurityPolicy(List.of(new ContentSecurityPolicyDirective(DEFAULT_SRC, QUOTED_SELF)));
        }
    }

    @Requires(property = "spec.name", pattern = "SubclassGenerator|CustomGenerator")
    @Controller("/custom-generator")
    static class CustomGeneratorController {
        @Get
        String index() {
            return "ok";
        }
    }
}
