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

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.micronaut.context.ApplicationContext;
import io.micronaut.context.annotation.Requires;
import io.micronaut.context.env.PropertySource;
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.MediaType;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.http.annotation.Produces;
import io.micronaut.http.client.HttpClient;
import io.micronaut.runtime.server.EmbeddedServer;
import io.micronaut.security.csp.report.ContentSecurityPolicyReport;
import io.micronaut.security.csp.report.ContentSecurityPolicyReportHandler;
import jakarta.inject.Singleton;
import io.micronaut.http.MutableHttpRequest;
import io.micronaut.runtime.context.scope.refresh.RefreshEvent;
import io.micronaut.security.csp.nonce.ContentSecurityPolicyNonceGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.slf4j.LoggerFactory;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The generator caches the directives it builds from the configuration, so a configuration refresh
 * must rebuild them, and must not let refreshed values skip the startup checks.
 */
class CspConfigurationRefreshTest {
    private static final String SPEC_NAME = "CspConfigurationRefreshTest";

    @Test
    void aRefreshedDirectiveConfigurationTakesEffectOnTheNextPolicy() {
        Map<String, Object> properties = new HashMap<>(Map.of(
            "micronaut.security.csp.img-src.values", List.of("https://a.example.com"),
            "micronaut.security.csp.script-src.nonce", true));
        try (ApplicationContext context = ApplicationContext.builder().propertySources(PropertySource.of("refreshable", properties)).start()) {
            ContentSecurityPolicyGenerator generator = context.getBean(ContentSecurityPolicyGenerator.class);
            assertEquals("img-src https://a.example.com", policy(generator).imgSrc().toHeaderValue());

            properties.put("micronaut.security.csp.img-src.values", List.of("https://b.example.com"));
            properties.put("micronaut.security.csp.script-src.self", true);
            properties.put("micronaut.security.csp.report-uri.enabled", true);
            properties.put("micronaut.security.csp.report-uri.values", List.of("https://reports.example.com/csp"));
            refresh(context);

            ContentSecurityPolicy refreshed = policy(generator);
            assertEquals("img-src https://b.example.com", refreshed.imgSrc().toHeaderValue());
            assertEquals("script-src 'nonce-requestnonce' 'self'", refreshed.scriptSrc().toHeaderValue(), "the nonce is still added per request");
            assertEquals("report-uri https://reports.example.com/csp", refreshed.reportUri().toHeaderValue());
        }
    }

    @Test
    void removingSettingsRestoresEnforcementAndDirectiveDefaults() {
        Map<String, Object> properties = new HashMap<>(Map.of(
            "spec.name", SPEC_NAME,
            "micronaut.security.csp.report-only", true,
            "micronaut.security.csp.img-src.values", List.of("https://images.example.com"),
            "micronaut.security.csp.script-src.nonce", true,
            "micronaut.security.csp.script-src.self", true,
            "micronaut.security.csp.frame-ancestors.enabled", false));
        try (ApplicationContext context = ApplicationContext.builder().propertySources(PropertySource.of("refreshable", properties)).start();
             EmbeddedServer server = context.getBean(EmbeddedServer.class).start();
             HttpClient httpClient = context.createBean(HttpClient.class, server.getURL())) {
            HttpResponse<String> before = httpClient.toBlocking().exchange(HttpRequest.GET("/csp-refresh"), String.class);
            String reportOnly = before.header(HttpHeaders.CONTENT_SECURITY_POLICY_REPORT_ONLY);
            assertNotNull(reportOnly);
            assertTrue(reportOnly.contains("img-src https://images.example.com"));
            assertTrue(reportOnly.contains("script-src 'nonce-"));

            properties.remove("micronaut.security.csp.report-only");
            properties.remove("micronaut.security.csp.img-src.values");
            properties.remove("micronaut.security.csp.script-src.nonce");
            properties.remove("micronaut.security.csp.frame-ancestors.enabled");
            refresh(context);

            HttpResponse<String> after = httpClient.toBlocking().exchange(HttpRequest.GET("/csp-refresh"), String.class);
            assertNull(after.header(HttpHeaders.CONTENT_SECURITY_POLICY_REPORT_ONLY));
            assertNotNull(after.header(HttpHeaders.CONTENT_SECURITY_POLICY));
            ContentSecurityPolicy policy = ContentSecurityPolicy.of(after);
            assertEquals("img-src 'none'", policy.imgSrc().toHeaderValue());
            assertEquals("script-src 'self'", policy.scriptSrc().toHeaderValue());
            assertEquals("frame-ancestors 'none'", policy.frameAncestors().toHeaderValue());
        }
    }

    @Test
    void anInvalidRefreshedValueIsRejectedAndThePreviousPolicyIsKept() {
        Map<String, Object> properties = new HashMap<>(Map.of("micronaut.security.csp.img-src.values", List.of("https://a.example.com")));
        try (ApplicationContext context = ApplicationContext.builder().propertySources(PropertySource.of("refreshable", properties)).start()) {
            ContentSecurityPolicyGenerator generator = context.getBean(ContentSecurityPolicyGenerator.class);

            properties.put("micronaut.security.csp.img-src.values", List.of("https://b.example.com; script-src *"));
            List<ILoggingEvent> events = captureErrors(() -> refresh(context));

            assertEquals("img-src https://a.example.com", policy(generator).imgSrc().toHeaderValue());
            assertEquals(1, events.size());
            assertTrue(events.get(0).getFormattedMessage().contains("micronaut.security.csp.img-src.values"), events.get(0)::getFormattedMessage);
        }
    }

    @Test
    void enablingNoncesInARefreshAddsTheNonceWithoutARestart() {
        Map<String, Object> properties = new HashMap<>(Map.of(
            "spec.name", SPEC_NAME,
            "micronaut.security.csp.script-src.self", true));
        try (ApplicationContext context = ApplicationContext.builder().propertySources(PropertySource.of("refreshable", properties)).start();
             EmbeddedServer server = context.getBean(EmbeddedServer.class).start();
             HttpClient httpClient = context.createBean(HttpClient.class, server.getURL())) {
            HttpResponse<String> before = httpClient.toBlocking().exchange(HttpRequest.GET("/csp-refresh"), String.class);
            assertEquals("script-src 'self'", ContentSecurityPolicy.of(before).scriptSrc().toHeaderValue());

            properties.put("micronaut.security.csp.script-src.nonce", true);
            refresh(context);

            HttpResponse<String> after = httpClient.toBlocking().exchange(HttpRequest.GET("/csp-refresh"), String.class);
            assertEquals("script-src 'nonce-" + after.body() + "' 'self'", ContentSecurityPolicy.of(after).scriptSrc().toHeaderValue(),
                "the template and the header must receive the same nonce");
            assertEquals("private", after.header(HttpHeaders.CACHE_CONTROL));
        }
    }

    @Test
    void aRejectedRefreshKeepsTheNonceOfThePreviousPolicy() {
        Map<String, Object> properties = new HashMap<>(Map.of(
            "spec.name", SPEC_NAME,
            "micronaut.security.csp.script-src.self", true,
            "micronaut.security.csp.script-src.nonce", true));
        try (ApplicationContext context = ApplicationContext.builder().propertySources(PropertySource.of("refreshable", properties)).start();
             EmbeddedServer server = context.getBean(EmbeddedServer.class).start();
             HttpClient httpClient = context.createBean(HttpClient.class, server.getURL())) {
            properties.put("micronaut.security.csp.script-src.nonce", false);
            properties.put("micronaut.security.csp.img-src.values", List.of("https://a.example.com; script-src *"));
            captureErrors(() -> refresh(context));

            HttpResponse<String> response = httpClient.toBlocking().exchange(HttpRequest.GET("/csp-refresh"), String.class);
            assertEquals("script-src 'nonce-" + response.body() + "' 'self'", ContentSecurityPolicy.of(response).scriptSrc().toHeaderValue(),
                "the previous policy, nonce included, stays in place");
        }
    }

    @Test
    void theReportingEndpointFollowsTheReportToGroupOfThePolicy() {
        Map<String, Object> properties = new HashMap<>(Map.of(
            "spec.name", SPEC_NAME,
            "micronaut.security.csp.report-to.enabled", true));
        try (ApplicationContext context = ApplicationContext.builder().propertySources(PropertySource.of("refreshable", properties)).start();
             EmbeddedServer server = context.getBean(EmbeddedServer.class).start();
             HttpClient httpClient = context.createBean(HttpClient.class, server.getURL())) {
            properties.put("micronaut.security.csp.report-to.group", "rejected");
            properties.put("micronaut.security.csp.img-src.values", List.of("https://a.example.com; script-src *"));
            captureErrors(() -> refresh(context));

            HttpResponse<String> rejected = httpClient.toBlocking().exchange(HttpRequest.GET("/csp-refresh"), String.class);
            assertEquals("report-to csp", ContentSecurityPolicy.of(rejected).reportTo().toHeaderValue());
            assertEquals("csp=\"/csp/report\"", rejected.header("Reporting-Endpoints"), "a rejected refresh changes neither");

            properties.put("micronaut.security.csp.report-to.group", "accepted");
            properties.put("micronaut.security.csp.img-src.values", List.of("https://a.example.com"));
            refresh(context);

            HttpResponse<String> accepted = httpClient.toBlocking().exchange(HttpRequest.GET("/csp-refresh"), String.class);
            assertEquals("report-to accepted", ContentSecurityPolicy.of(accepted).reportTo().toHeaderValue());
            assertEquals("accepted=\"/csp/report\"", accepted.header("Reporting-Endpoints"), "an accepted refresh changes both");

            properties.remove("micronaut.security.csp.report-to.group");
            refresh(context);

            HttpResponse<String> restored = httpClient.toBlocking().exchange(HttpRequest.GET("/csp-refresh"), String.class);
            assertEquals("report-to csp", ContentSecurityPolicy.of(restored).reportTo().toHeaderValue());
            assertEquals("csp=\"/csp/report\"", restored.header("Reporting-Endpoints"));
        }
    }

    @Test
    void revalidationAfterAGroupRenameKeepsThePolicyAndTheEndpointsOfTheCachedPage() {
        Map<String, Object> properties = new HashMap<>(Map.of(
            "spec.name", SPEC_NAME,
            "micronaut.security.csp.report-to.enabled", true));
        try (ApplicationContext context = ApplicationContext.builder().propertySources(PropertySource.of("refreshable", properties)).start();
             EmbeddedServer server = context.getBean(EmbeddedServer.class).start();
             HttpClient httpClient = context.createBean(HttpClient.class, server.getURL())) {
            HttpResponse<String> page = httpClient.toBlocking().exchange(HttpRequest.GET("/csp-refresh/revalidated"), String.class);
            assertEquals("report-to csp", ContentSecurityPolicy.of(page).reportTo().toHeaderValue());
            assertEquals("csp=\"/csp/report\"", page.header("Reporting-Endpoints"));

            properties.put("micronaut.security.csp.report-to.group", "renamed");
            refresh(context);

            HttpResponse<String> revalidated = httpClient.toBlocking().exchange(HttpRequest.GET("/csp-refresh/revalidated")
                .header(HttpHeaders.IF_NONE_MATCH, page.header(HttpHeaders.ETAG)), String.class);
            assertEquals(304, revalidated.code());
            assertNull(revalidated.header(HttpHeaders.CONTENT_SECURITY_POLICY), "the cache keeps the policy stored with the page");
            assertNull(revalidated.header("Reporting-Endpoints"), "the cache keeps the endpoint for the group that the stored policy names");

            HttpResponse<String> fresh = httpClient.toBlocking().exchange(HttpRequest.GET("/csp-refresh/revalidated"), String.class);
            assertEquals("report-to renamed", ContentSecurityPolicy.of(fresh).reportTo().toHeaderValue());
            assertEquals("renamed=\"/csp/report\"", fresh.header("Reporting-Endpoints"));
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"1", "ture", " true "})
    void aRefreshedSettingThatIsNotABooleanIsRejected(String value) {
        Map<String, Object> properties = new HashMap<>(Map.of(
            "micronaut.security.csp.script-src.self", true,
            "micronaut.security.csp.script-src.nonce", true,
            "micronaut.security.csp.script-src.unsafe-inline", true));
        try (ApplicationContext context = ApplicationContext.builder().propertySources(PropertySource.of("refreshable", properties)).start()) {
            ContentSecurityPolicyGenerator generator = context.getBean(ContentSecurityPolicyGenerator.class);

            properties.put("micronaut.security.csp.script-src.nonce", value);
            properties.put("micronaut.security.csp.frame-ancestors.enabled", value);
            List<ILoggingEvent> errors = capture(Level.ERROR, ContentSecurityPolicyGeneratorRefreshListener.class, () -> refresh(context));

            ContentSecurityPolicy policy = policy(generator);
            assertEquals("script-src 'nonce-requestnonce' 'self' 'unsafe-inline'", policy.scriptSrc().toHeaderValue(),
                "the nonce stays, so browsers keep ignoring 'unsafe-inline'");
            assertEquals("frame-ancestors 'none'", policy.frameAncestors().toHeaderValue());
            assertEquals(1, errors.size());
            assertTrue(errors.get(0).getFormattedMessage().contains("not a boolean"), errors.get(0)::getFormattedMessage);
        }
    }

    @Test
    void reportOnlyModeChangesWithTheRefreshedPolicyOnly() {
        Map<String, Object> properties = new HashMap<>(Map.of("spec.name", SPEC_NAME));
        try (ApplicationContext context = ApplicationContext.builder().propertySources(PropertySource.of("refreshable", properties)).start();
             EmbeddedServer server = context.getBean(EmbeddedServer.class).start();
             HttpClient httpClient = context.createBean(HttpClient.class, server.getURL())) {
            properties.put("micronaut.security.csp.report-only", true);
            properties.put("micronaut.security.csp.img-src.values", List.of("https://a.example.com; script-src *"));
            captureErrors(() -> refresh(context));

            HttpResponse<String> rejected = httpClient.toBlocking().exchange(HttpRequest.GET("/csp-refresh"), String.class);
            assertNotNull(rejected.header(HttpHeaders.CONTENT_SECURITY_POLICY), "the previous policy keeps being enforced");
            assertNull(rejected.header(HttpHeaders.CONTENT_SECURITY_POLICY_REPORT_ONLY));

            properties.put("micronaut.security.csp.img-src.values", List.of("https://a.example.com"));
            refresh(context);

            HttpResponse<String> accepted = httpClient.toBlocking().exchange(HttpRequest.GET("/csp-refresh"), String.class);
            assertNull(accepted.header(HttpHeaders.CONTENT_SECURITY_POLICY));
            assertEquals("img-src https://a.example.com",
                ContentSecurityPolicy.of(accepted.getHeaders(), HttpHeaders.CONTENT_SECURITY_POLICY_REPORT_ONLY).imgSrc().toHeaderValue());
        }
    }

    @Test
    void warnsThatTheReportEndpointNeedsARestartWhenARefreshTogglesReportTo() {
        Map<String, Object> properties = new HashMap<>();
        try (ApplicationContext context = ApplicationContext.builder().propertySources(PropertySource.of("refreshable", properties)).start()) {
            ContentSecurityPolicyGenerator generator = context.getBean(ContentSecurityPolicyGenerator.class);

            properties.put("micronaut.security.csp.report-to.enabled", true);
            List<ILoggingEvent> warnings = capture(Level.WARN, () -> refresh(context));

            assertEquals("report-to csp", policy(generator).reportTo().toHeaderValue());
            assertEquals(1, warnings.size());
            assertTrue(warnings.get(0).getFormattedMessage().contains("micronaut.security.csp.report-to.enabled"), warnings.get(0)::getFormattedMessage);

            properties.put("micronaut.security.csp.img-src.self", true);
            assertEquals(List.of(), capture(Level.WARN, () -> refresh(context)), "only a change of report-to.enabled is reported");
        }
    }

    private static void refresh(ApplicationContext context) {
        Map<String, Object> changes = context.getEnvironment().refreshAndDiff();
        context.publishEvent(new RefreshEvent(changes));
    }

    private static ContentSecurityPolicy policy(ContentSecurityPolicyGenerator generator) {
        MutableHttpRequest<?> request = HttpRequest.GET("/");
        request.setAttribute(ContentSecurityPolicyNonceGenerator.CSP_NONCE_ATTRIBUTE, "requestnonce");
        return generator.contentSecurityPolicy(request);
    }

    private static List<ILoggingEvent> captureErrors(Runnable action) {
        return capture(Level.ERROR, action);
    }

    private static List<ILoggingEvent> capture(Level level, Runnable action) {
        return capture(level, DefaultContentSecurityPolicyGenerator.class, action);
    }

    private static List<ILoggingEvent> capture(Level level, Class<?> loggerClass, Runnable action) {
        Logger logger = (Logger) LoggerFactory.getLogger(loggerClass);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            action.run();
        } finally {
            logger.detachAppender(appender);
        }
        return appender.list.stream().filter(event -> event.getLevel() == level).toList();
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Singleton
    static class NoOpReportHandler implements ContentSecurityPolicyReportHandler {
        @Override
        public void handle(List<ContentSecurityPolicyReport> reports, HttpRequest<?> request) {
        }
    }

    @Requires(property = "spec.name", value = SPEC_NAME)
    @Controller("/csp-refresh")
    static class RefreshController {
        private static final String ETAG = "\"v1\"";

        @Get
        @Produces(MediaType.TEXT_HTML)
        String index(HttpRequest<?> request) {
            return request.getAttribute(ContentSecurityPolicyNonceGenerator.CSP_NONCE_ATTRIBUTE, String.class).orElse("no nonce");
        }

        @Get("/revalidated")
        @Produces(MediaType.TEXT_HTML)
        HttpResponse<String> revalidated(HttpRequest<?> request) {
            if (ETAG.equals(request.getHeaders().get(HttpHeaders.IF_NONE_MATCH))) {
                return HttpResponse.<String>notModified().header(HttpHeaders.ETAG, ETAG);
            }
            return HttpResponse.ok("page").header(HttpHeaders.ETAG, ETAG);
        }
    }
}
