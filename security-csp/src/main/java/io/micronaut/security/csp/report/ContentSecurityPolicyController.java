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
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpRequestWrapper;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.MediaType;
import io.micronaut.http.ServerHttpRequest;
import io.micronaut.http.annotation.Consumes;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Post;
import io.micronaut.http.body.ByteBody;
import io.micronaut.http.codec.CodecException;
import io.micronaut.scheduling.TaskExecutors;
import io.micronaut.scheduling.annotation.ExecuteOn;
import org.jspecify.annotations.Nullable;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.List;
import java.util.function.Supplier;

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
 * route binds no body argument, so the server does not buffer the body before the route runs; the
 * route reads it as a stream, and the size limit of {@link ContentSecurityPolicyReportBodyReader}
 * bounds the bytes received for a request, also without a {@code Content-Length}, on the Netty
 * server and on servlet runtimes alike. The handler runs on the same executor, so it may perform I/O.
 * It must treat every field as untrusted input.</p>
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
     * @param request request that delivered the reports
     * @return HTTP 204 for an accepted batch, or HTTP 400 for a body that is not a valid batch
     */
    @ExecuteOn(TaskExecutors.BLOCKING)
    @Post
    @Consumes(APPLICATION_REPORTS_JSON)
    HttpResponse<?> report(HttpRequest<?> request) {
        InputStream bodyStream = requestBody(request);
        if (bodyStream == null) {
            return HttpResponse.badRequest();
        }
        List<ContentSecurityPolicyReport> reports;
        // Closing the stream discards the part of a rejected body that was not read.
        try (InputStream stream = bodyStream) {
            reports = reader.read(REPORTS, REPORTS_JSON, request.getHeaders(), stream);
        } catch (CodecException | IOException e) {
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
     * Returns the body of the request as a stream. The body of a server request, possibly behind a
     * request wrapper, is split off the request, which keeps owning it, and only opened on the first
     * read, after the reader checked the declared {@code Content-Length}: a servlet runtime reads a
     * small declared body completely when the body is opened. Binding a body argument instead would
     * make a servlet runtime read the whole body before the route runs. Only a request that is not
     * a server request falls back to the body that the runtime converts to bytes.
     *
     * @param request the current request
     * @return the body, or {@code null} when the request has none
     */
    private static @Nullable InputStream requestBody(HttpRequest<?> request) {
        for (HttpRequest<?> candidate = request; candidate != null;
             candidate = candidate instanceof HttpRequestWrapper<?> wrapper ? wrapper.getDelegate() : null) {
            if (candidate instanceof ServerHttpRequest<?> serverRequest) {
                return new OpenOnReadInputStream(() -> serverRequest.byteBody().split(ByteBody.SplitBackpressureMode.FASTEST).toInputStream());
            }
        }
        return request.getBody(byte[].class).map(ByteArrayInputStream::new).orElse(null);
    }

    /**
     * An input stream that opens its source on the first read, and closes it only if it was opened.
     */
    private static final class OpenOnReadInputStream extends InputStream {
        private final Supplier<InputStream> source;
        private @Nullable InputStream opened;

        OpenOnReadInputStream(Supplier<InputStream> source) {
            this.source = source;
        }

        @Override
        public int read() throws IOException {
            return stream().read();
        }

        @Override
        public int read(byte[] buffer, int offset, int length) throws IOException {
            return stream().read(buffer, offset, length);
        }

        @Override
        public void close() throws IOException {
            if (opened != null) {
                opened.close();
            }
        }

        private InputStream stream() {
            InputStream current = opened;
            if (current == null) {
                current = source.get();
                opened = current;
            }
            return current;
        }
    }
}
