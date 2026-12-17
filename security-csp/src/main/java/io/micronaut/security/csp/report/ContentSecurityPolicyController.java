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

import io.micronaut.context.annotation.Requires;
import io.micronaut.core.annotation.Internal;
import io.micronaut.core.type.Argument;
import io.micronaut.http.HttpHeaders;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.MediaType;
import io.micronaut.http.annotation.Body;
import io.micronaut.http.annotation.Consumes;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Post;
import io.micronaut.http.codec.CodecException;
import io.micronaut.scheduling.TaskExecutors;
import io.micronaut.scheduling.annotation.ExecuteOn;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Receives Content Security Policy reports delivered through the Reporting API.
 *
 * <p>User agents deliver one or more reports as a JSON array using the
 * {@code application/reports+json} media type. The controller is registered only when the
 * {@code report-to} directive is enabled, a {@link ContentSecurityPolicyReportHandler} bean exists and a
 * JSON runtime provides the {@code JsonMapper} that decodes the reports.
 * Each accepted batch that contains CSP reports is passed to the configured
 * {@link ContentSecurityPolicyReportHandler} bean.</p>
 *
 * <p>The body is decoded on the blocking executor, not on the event loop: the endpoint is anonymous,
 * so a large or malformed body must not be parsed on a thread that serves other connections. The
 * route binds a {@link ReportStream} after the filters run, so a filter that continues with a
 * mutable view of the request does not hide the body. The Netty server streams the body through
 * {@link ContentSecurityPolicyReportStreamBinder}, and a servlet runtime
 * hands it to {@link ContentSecurityPolicyReportStreamReader}, which reads at most one byte over the
 * size limit of {@link ContentSecurityPolicyReportBodyReader}. The limit therefore bounds the bytes
 * received for a request, also without a {@code Content-Length}; a body whose
 * {@code Content-Length} declares more is rejected by {@link ContentSecurityPolicyReportLengthFilter}
 * before the server opens it. The handler runs on the same executor, so it may perform I/O. It must
 * treat every field as untrusted input.</p>
 *
 * @see <a href="https://w3c.github.io/reporting/#try-delivery">Reporting API report delivery</a>
 */
@Controller("${" + ContentSecurityPolicyControllerConfigurationProperties.PREFIX + ".path:"
    + ContentSecurityPolicyControllerConfigurationProperties.DEFAULT_PATH + "}")
@Requires(beans = ContentSecurityPolicyReportHandler.class)
@Requires(condition = ReportToEnabledCondition.class)
@Requires(beans = ContentSecurityPolicyControllerConfiguration.class)
@Requires(beans = ContentSecurityPolicyReportBodyReader.class)
@Internal
class ContentSecurityPolicyController {
    static final String APPLICATION_REPORTS_JSON = "application/reports+json";
    private static final MediaType REPORTS_JSON = MediaType.of(APPLICATION_REPORTS_JSON);
    private static final Argument<List<ContentSecurityPolicyReport>> REPORTS = Argument.listOf(ContentSecurityPolicyReport.class);

    private static final Logger LOG = LoggerFactory.getLogger(ContentSecurityPolicyController.class);
    private final AtomicBoolean missingBodyLogged = new AtomicBoolean();
    private final ContentSecurityPolicyReportHandler handler;
    private final ContentSecurityPolicyReportBodyReader reader;

    /**
     * Creates the controller with the application's report handler.
     *
     * @param handler processes each accepted report batch
     * @param reader decodes and checks a report batch
     */
    ContentSecurityPolicyController(ContentSecurityPolicyReportHandler handler,
                                    ContentSecurityPolicyReportBodyReader reader) {
        this.handler = handler;
        this.reader = reader;
    }

    /**
     * Accepts a batch of reports and acknowledges successful delivery without a response body.
     *
     * <p>On the Netty server, {@code body} is the body of the original request, also behind a
     * mutable view a filter continued with, unless a filter set a body on the view: then the server
     * binds no stream, and the body of the view is decoded. A servlet runtime binds the body of the
     * original request unless a filter set an {@link InputStream} as the body of the view; it
     * ignores a body of another type, as it does for any body argument.</p>
     *
     * @param request request that delivered the reports
     * @param body the body the server binds, or {@code null} when it binds none
     * @return HTTP 204 for an accepted batch, or HTTP 400 for a body that is not a valid batch
     */
    @ExecuteOn(TaskExecutors.BLOCKING)
    @Post
    @Consumes(APPLICATION_REPORTS_JSON)
    HttpResponse<Void> report(HttpRequest<?> request, @Body @Nullable ReportStream body) {
        InputStream bodyStream = body != null ? body.stream() : requestBody(request);
        if (bodyStream == null) {
            return HttpResponse.badRequest();
        }
        List<ContentSecurityPolicyReport> reports;
        // Closing the stream discards the part of a rejected body that was not read.
        try (InputStream stream = bodyStream) {
            reports = reader.read(REPORTS, REPORTS_JSON, request.getHeaders(), stream);
        } catch (CodecException | IOException _) {
            // The reader logged the reason; the response does not repeat it to the anonymous client.
            return HttpResponse.badRequest();
        }
        if (reports == null) {
            return HttpResponse.badRequest();
        }
        if (!reports.isEmpty()) {
            // An empty batch, or one with only non-CSP reports, leaves the handler nothing to do.
            handler.handle(List.copyOf(reports), request);
        }
        return HttpResponse.noContent();
    }

    /**
     * Returns the body of a request for which the server binds no stream, such as the body a filter
     * set on a mutable view on the Netty server. A request that declares a body that cannot be read
     * as bytes is logged, once, because it may carry a valid batch.
     *
     * @param request the current request
     * @return the body, or {@code null} when the request has none
     */
    private @Nullable InputStream requestBody(HttpRequest<?> request) {
        InputStream body = request.getBody(byte[].class).map(ByteArrayInputStream::new).orElse(null);
        if (LOG.isWarnEnabled() && body == null && declaresBody(request) && missingBodyLogged.compareAndSet(false, true)) {
            LOG.warn("A report delivery to the CSP report controller is rejected with HTTP 400: it declares a body, but the server bound "
                + "no body stream and its body ({}) cannot be read as bytes. Further such deliveries are not logged.",
                request.getBody().map(b -> b.getClass().getName()).orElse("none"));
        }
        return body;
    }

    private static boolean declaresBody(HttpRequest<?> request) {
        return request.getContentLength() > 0 || request.getHeaders().contains(HttpHeaders.TRANSFER_ENCODING);
    }

    /**
     * A distinct body type keeps the CSP delivery limit local to this controller.
     *
     * @param stream the report delivery
     */
    @Internal
    record ReportStream(InputStream stream) {
    }
}
