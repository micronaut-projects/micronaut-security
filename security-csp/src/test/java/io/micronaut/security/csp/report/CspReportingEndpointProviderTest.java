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
package io.micronaut.security.csp.report;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.micronaut.context.exceptions.ConfigurationException;
import io.micronaut.http.HttpRequest;
import io.micronaut.runtime.context.scope.refresh.RefreshEvent;
import io.micronaut.security.csp.DefaultContentSecurityPolicyGenerator;
import io.micronaut.security.csp.conf.ContentSecurityPolicyConfigurationProperties;
import io.micronaut.security.csp.conf.ContentSecurityPolicyDirectiveConfigurations;
import io.micronaut.security.csp.conf.reportto.ReportToConfigurationProperties;
import io.micronaut.security.csp.conf.reporturi.ReportUriConfigurationProperties;
import io.micronaut.security.reporting.ReportingEndpoint;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CspReportingEndpointProviderTest {

    @ParameterizedTest
    @ValueSource(strings = {"", "//other-host.example/x", "relative/path", "csp/report", "/csp report", "/csp\"report", "/csp\\report",
        "/reports/csp?x=y", "/reports/csp#collector", "/./reports", "/reports/../csp", "/reports/.", "/reports/%2e%2E", "/.%2e/csp"})
    void rejectsAPathThatIsNotALocalAbsolutePath(String path) {
        ContentSecurityPolicyControllerConfigurationProperties controller = new ContentSecurityPolicyControllerConfigurationProperties();
        controller.setPath(path);

        assertThrows(ConfigurationException.class, () -> provider(enabledReportTo(), controller, List.of()));
        assertFalse(path.matches(ContentSecurityPolicyControllerConfigurationProperties.LOCAL_PATH_REGEX),
            "the bean-validation constraint of the property must reject the same paths");
    }

    @ParameterizedTest
    @ValueSource(strings = {"CSP", "csp group", "csp;x", "1csp"})
    void rejectsAGroupThatReportingEndpointsCannotCarry(String group) {
        ReportToConfigurationProperties reportTo = enabledReportTo();
        reportTo.setGroup(group);

        ConfigurationException exception = assertThrows(ConfigurationException.class,
            () -> provider(reportTo, new ContentSecurityPolicyControllerConfigurationProperties(), List.of()));

        assertEquals("micronaut.security.csp.report-to.group is \"" + group + "\"; it must start with a lowercase letter or * and use only "
            + "lowercase letters, digits and _ . * -, for example csp, the grammar of a Reporting-Endpoints name", exception.getMessage());
    }

    @Test
    void advertisesALocalPath() {
        ContentSecurityPolicyControllerConfigurationProperties controller = new ContentSecurityPolicyControllerConfigurationProperties();
        controller.setPath("/reports/csp");

        ReportingEndpoint endpoint = provider(enabledReportTo(), controller, List.of()).reportingEndpoint(HttpRequest.GET("/"));

        assertNotNull(endpoint);
        assertEquals("csp", endpoint.getName());
        assertEquals(URI.create("/reports/csp"), endpoint.getUrl());
    }

    @Test
    void followsARefreshedGroupSoThatItKeepsMatchingTheReportToDirective() {
        ReportToConfigurationProperties reportTo = enabledReportTo();
        CspReportingEndpointProvider provider = provider(reportTo, new ContentSecurityPolicyControllerConfigurationProperties(), List.of());
        assertEquals(Set.of(ReportToConfigurationProperties.PREFIX), provider.getObservedConfigurationPrefixes());

        reportTo.setGroup("csp2");
        provider.onApplicationEvent(new RefreshEvent(Map.of(ReportToConfigurationProperties.PREFIX + ".group", "csp")));

        assertEquals("csp2", provider.reportingEndpoint(HttpRequest.GET("/")).getName());
    }

    @Test
    void keepsThePreviousGroupWhenTheRefreshedOneIsInvalid() {
        ReportToConfigurationProperties reportTo = enabledReportTo();
        CspReportingEndpointProvider provider = provider(reportTo, new ContentSecurityPolicyControllerConfigurationProperties(), List.of());

        reportTo.setGroup("CSP 2");
        List<ILoggingEvent> events = capture(() -> provider.onApplicationEvent(new RefreshEvent(Map.of())));

        assertEquals("csp", provider.reportingEndpoint(HttpRequest.GET("/")).getName());
        assertEquals(1, events.size());
        assertEquals(Level.ERROR, events.get(0).getLevel());
    }

    @Test
    void defersToAConfiguredEndpointWithTheSameNameAndWarnsWhenItReceivesTheReportsElsewhere() {
        List<ILoggingEvent> events = capture(() -> {
            CspReportingEndpointProvider provider = provider(enabledReportTo(), new ContentSecurityPolicyControllerConfigurationProperties(),
                List.of(endpoint("csp", "https://reports.example.com/csp")));

            assertNull(provider.reportingEndpoint(HttpRequest.GET("/")), "the Reporting API module would warn about a duplicate name on every response");
        });

        assertEquals(1, events.size());
        assertEquals(Level.WARN, events.get(0).getLevel());
        assertTrue(events.get(0).getFormattedMessage().contains("https://reports.example.com/csp"), events.get(0)::getFormattedMessage);
        assertTrue(events.get(0).getFormattedMessage().contains("/csp/report"), events.get(0)::getFormattedMessage);
    }

    @Test
    void defersSilentlyToAConfiguredEndpointForTheController() {
        List<ILoggingEvent> events = capture(() -> {
            CspReportingEndpointProvider provider = provider(enabledReportTo(), new ContentSecurityPolicyControllerConfigurationProperties(),
                List.of(endpoint("other", "/other"), endpoint("csp", "/csp/report")));

            assertNull(provider.reportingEndpoint(HttpRequest.GET("/")));
        });

        assertEquals(List.of(), events);
    }

    @ParameterizedTest
    @ValueSource(strings = {""})
    @NullSource
    void advertisesTheControllerWhenTheConfiguredEndpointWithTheSameNameHasNoUrl(String url) {
        List<ILoggingEvent> events = capture(() -> {
            CspReportingEndpointProvider provider = provider(enabledReportTo(), new ContentSecurityPolicyControllerConfigurationProperties(),
                List.of(endpoint("csp", url == null ? null : URI.create(url))));

            ReportingEndpoint endpoint = provider.reportingEndpoint(HttpRequest.GET("/"));

            assertNotNull(endpoint, "the Reporting API module omits an endpoint without a URL, so the group would not be advertised");
            assertEquals("csp", endpoint.getName());
            assertEquals(URI.create("/csp/report"), endpoint.getUrl());
        });

        assertEquals(List.of(), events, "the Reporting API module already warns about the endpoint without a URL");
    }

    @Test
    void defersToTheFirstConfiguredEndpointWithTheSameNameThatHasAUrl() {
        CspReportingEndpointProvider provider = provider(enabledReportTo(), new ContentSecurityPolicyControllerConfigurationProperties(),
            List.of(endpoint("csp", (URI) null), endpoint("csp", URI.create("/csp/report"))));

        assertNull(provider.reportingEndpoint(HttpRequest.GET("/")), "the Reporting API module advertises the endpoint that has a URL");
    }

    @Test
    void advertisesTheControllerNextToConfiguredEndpointsWithOtherNames() {
        CspReportingEndpointProvider provider = provider(enabledReportTo(), new ContentSecurityPolicyControllerConfigurationProperties(),
            List.of(endpoint("other", "/other")));

        assertEquals("csp", provider.reportingEndpoint(HttpRequest.GET("/")).getName());
    }

    @Test
    void followsTheReportToDirectiveOfTheDefaultGenerator() {
        ReportToConfigurationProperties reportTo = enabledReportTo();
        DefaultContentSecurityPolicyGenerator generator = new DefaultContentSecurityPolicyGenerator(new ContentSecurityPolicyConfigurationProperties(),
            ContentSecurityPolicyDirectiveConfigurations.builder().reportTo(reportTo).build()) { };
        CspReportingEndpointProvider provider = new CspReportingEndpointProvider(reportTo,
            new ContentSecurityPolicyControllerConfigurationProperties(), null, List.of(), generator, new ReportUriConfigurationProperties());

        // Re-bound by a refresh; the generator has not rebuilt its policy.
        reportTo.setGroup("csp2");
        provider.onApplicationEvent(new RefreshEvent(Map.of()));

        assertEquals("csp", provider.reportingEndpoint(HttpRequest.GET("/")).getName(), "the endpoint matches the report-to directive sent");
    }

    @Test
    void advertisesTheGroupThatThePolicyOfTheSameRequestNames() {
        ReportToConfigurationProperties reportTo = enabledReportTo();
        // The default generator keeps the configuration that a request first used for the whole request.
        DefaultContentSecurityPolicyGenerator generator = new DefaultContentSecurityPolicyGenerator(new ContentSecurityPolicyConfigurationProperties(),
            ContentSecurityPolicyDirectiveConfigurations.builder().reportTo(reportTo).build()) {
            @Override
            public String reportToGroup(HttpRequest<?> request) {
                return request.getPath().substring(1);
            }
        };
        CspReportingEndpointProvider provider = new CspReportingEndpointProvider(reportTo,
            new ContentSecurityPolicyControllerConfigurationProperties(), null, List.of(), generator, new ReportUriConfigurationProperties());

        assertEquals("first", provider.reportingEndpoint(HttpRequest.GET("/first")).getName());
        assertEquals("second", provider.reportingEndpoint(HttpRequest.GET("/second")).getName());
    }

    @ParameterizedTest
    @ValueSource(strings = {"/csp/report", " /csp/report ", "/csp/report?source=csp"})
    void warnsWhenReportUriTargetsTheController(String value) {
        ReportUriConfigurationProperties reportUri = new ReportUriConfigurationProperties();
        reportUri.setEnabled(true);
        reportUri.setValues(List.of("https://reports.example.com/csp", value));

        List<ILoggingEvent> events = capture(() -> new CspReportingEndpointProvider(enabledReportTo(),
            new ContentSecurityPolicyControllerConfigurationProperties(), null, List.of(), request -> null, reportUri));

        assertEquals(1, events.size());
        assertEquals(Level.WARN, events.get(0).getLevel());
        assertTrue(events.get(0).getFormattedMessage().contains("application/csp-report"), events.get(0)::getFormattedMessage);
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://reports.example.com/csp/report", "https://app.example.com/csp/report", "//reports.example.com/csp/report",
        "csp/report"})
    void doesNotWarnAboutAReportUriThatMayTargetAnotherServer(String value) {
        ReportUriConfigurationProperties reportUri = new ReportUriConfigurationProperties();
        reportUri.setEnabled(true);
        reportUri.setValues(List.of(value));

        List<ILoggingEvent> events = capture(() -> new CspReportingEndpointProvider(enabledReportTo(),
            new ContentSecurityPolicyControllerConfigurationProperties(), null, List.of(), request -> null, reportUri));

        assertEquals(List.of(), events, "an absolute URL with the controller path may name a collector that accepts application/csp-report");
    }

    @Test
    void doesNotWarnAboutADisabledOrUnrelatedReportUri() {
        ReportUriConfigurationProperties disabled = new ReportUriConfigurationProperties();
        disabled.setValues(List.of("/csp/report"));
        ReportUriConfigurationProperties other = new ReportUriConfigurationProperties();
        other.setEnabled(true);
        other.setValues(List.of("https://reports.example.com/csp", "not a uri"));

        List<ILoggingEvent> events = capture(() -> {
            new CspReportingEndpointProvider(enabledReportTo(), new ContentSecurityPolicyControllerConfigurationProperties(), null, List.of(),
                request -> null, disabled);
            new CspReportingEndpointProvider(enabledReportTo(), new ContentSecurityPolicyControllerConfigurationProperties(), null, List.of(),
                request -> null, other);
        });

        assertEquals(List.of(), events);
    }

    private static CspReportingEndpointProvider provider(ReportToConfigurationProperties reportTo,
                                                         ContentSecurityPolicyControllerConfigurationProperties controller,
                                                         List<ReportingEndpoint> staticEndpoints) {
        return new CspReportingEndpointProvider(reportTo, controller, null, staticEndpoints, request -> null, new ReportUriConfigurationProperties());
    }

    private static ReportingEndpoint endpoint(String name, String url) {
        return endpoint(name, URI.create(url));
    }

    private static ReportingEndpoint endpoint(String name, @Nullable URI url) {
        return new ReportingEndpoint() {
            @Override
            public String getName() {
                return name;
            }

            @Override
            public URI getUrl() {
                // A configuration entry without a url returns null, although the contract is non-null.
                return url;
            }
        };
    }

    private static ReportToConfigurationProperties enabledReportTo() {
        ReportToConfigurationProperties reportTo = new ReportToConfigurationProperties();
        reportTo.setEnabled(true);
        return reportTo;
    }

    private static List<ILoggingEvent> capture(Runnable action) {
        Logger logger = (Logger) LoggerFactory.getLogger(CspReportingEndpointProvider.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            action.run();
        } finally {
            logger.detachAppender(appender);
        }
        return appender.list;
    }
}
