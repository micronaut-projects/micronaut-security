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
import io.micronaut.core.type.Headers;
import io.micronaut.http.MediaType;
import io.micronaut.http.annotation.Consumes;
import io.micronaut.http.body.MessageBodyReader;
import io.micronaut.http.codec.CodecException;
import io.micronaut.security.csp.report.ContentSecurityPolicyController.ReportStream;
import jakarta.inject.Singleton;
import org.jspecify.annotations.Nullable;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;

/**
 * Binds the body of a report delivery as an {@link InputStream} on runtimes that bind a stream
 * through a message body reader, such as servlet runtimes, for {@link ContentSecurityPolicyController}.
 *
 * <p>Such a runtime opens the body of the request, passes it to this reader and closes it once the
 * reader returns. The reader therefore copies the body, but reads at most one byte over
 * {@link ContentSecurityPolicyReportBodyReader#MAX_BODY_BYTES}. The extra byte lets the body
 * reader detect an oversized batch even when the JSON array ends before the limit. The Netty
 * server streams an {@link InputStream} itself and does not use this reader.</p>
 */
@Internal
@Requires(beans = ContentSecurityPolicyController.class)
@Singleton
@Consumes(ContentSecurityPolicyController.APPLICATION_REPORTS_JSON)
final class ContentSecurityPolicyReportStreamReader implements MessageBodyReader<ReportStream> {
    private static final String UNREADABLE = "The body of a Reporting API batch could not be read";
    private static final int LIMIT = ContentSecurityPolicyReportBodyReader.MAX_BODY_BYTES;

    @Override
    public ReportStream read(Argument<ReportStream> type,
                             @Nullable MediaType mediaType,
                             Headers httpHeaders,
                             InputStream inputStream) throws CodecException {
        try {
            return new ReportStream(new ByteArrayInputStream(inputStream.readNBytes(LIMIT + 1)));
        } catch (IOException e) {
            throw new CodecException(UNREADABLE, e);
        }
    }
}
