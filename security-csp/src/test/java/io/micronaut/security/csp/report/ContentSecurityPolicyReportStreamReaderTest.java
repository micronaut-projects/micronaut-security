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

import io.micronaut.core.type.Argument;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.MediaType;
import io.micronaut.http.MutableHttpHeaders;
import io.micronaut.http.codec.CodecException;
import io.micronaut.security.csp.report.ContentSecurityPolicyController.ReportStream;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class ContentSecurityPolicyReportStreamReaderTest {
    private static final Argument<ReportStream> TYPE = Argument.of(ReportStream.class);
    private static final MediaType REPORTS_JSON = MediaType.of(ContentSecurityPolicyController.APPLICATION_REPORTS_JSON);

    private final ContentSecurityPolicyReportStreamReader reader = new ContentSecurityPolicyReportStreamReader();

    @Test
    void copiesABodyWithinTheLimit() throws IOException {
        byte[] body = "[]".getBytes(StandardCharsets.UTF_8);

        InputStream copy = reader.read(TYPE, REPORTS_JSON, headers(), new ByteArrayInputStream(body)).stream();

        assertArrayEquals(body, copy.readAllBytes());
    }

    @Test
    void copiesABodyThatFillsTheLimit() throws IOException {
        byte[] body = new byte[ContentSecurityPolicyReportBodyReader.MAX_BODY_BYTES];

        InputStream copy = reader.read(TYPE, REPORTS_JSON, headers(), new ByteArrayInputStream(body)).stream();

        assertEquals(body.length, copy.readAllBytes().length);
    }

    @Test
    void retainsExactlyOneByteOverTheLimitForTheBodyReader() throws IOException {
        CountingInputStream body = new CountingInputStream(new byte[ContentSecurityPolicyReportBodyReader.MAX_BODY_BYTES * 2]);

        InputStream copy = reader.read(TYPE, REPORTS_JSON, headers(), body).stream();

        assertEquals(ContentSecurityPolicyReportBodyReader.MAX_BODY_BYTES + 1, body.read);
        assertEquals(body.read, copy.readAllBytes().length);
    }

    @Test
    void rejectsABodyThatCannotBeRead() {
        InputStream failing = new InputStream() {
            @Override
            public int read() throws IOException {
                throw new IOException("connection reset");
            }
        };

        CodecException exception = assertThrows(CodecException.class, () -> reader.read(TYPE, REPORTS_JSON, headers(), failing));

        assertEquals("The body of a Reporting API batch could not be read", exception.getMessage());
    }

    private static MutableHttpHeaders headers() {
        return HttpRequest.POST(ContentSecurityPolicyControllerConfigurationProperties.DEFAULT_PATH, null).getHeaders();
    }

    /**
     * Counts the bytes read from it.
     */
    private static final class CountingInputStream extends ByteArrayInputStream {
        private int read;

        CountingInputStream(byte[] bytes) {
            super(bytes);
        }

        @Override
        public synchronized int read() {
            int b = super.read();
            if (b != -1) {
                read++;
            }
            return b;
        }

        @Override
        public synchronized int read(byte[] b, int off, int len) {
            int count = super.read(b, off, len);
            if (count > 0) {
                read += count;
            }
            return count;
        }
    }
}
