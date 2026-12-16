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

import io.micronaut.runtime.server.EmbeddedServer;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Sends report deliveries over a raw socket, to control how much of a body the client sends.
 */
final class ReportDeliverySockets {
    private static final int TIMEOUT_MILLIS = 10_000;

    private ReportDeliverySockets() {
    }

    static Socket connect(EmbeddedServer server) throws IOException {
        Socket socket = new Socket(server.getHost(), server.getPort());
        socket.setSoTimeout(TIMEOUT_MILLIS);
        return socket;
    }

    static byte[] headers(EmbeddedServer server, String... headers) {
        StringBuilder request = new StringBuilder("POST " + ContentSecurityPolicyControllerConfigurationProperties.DEFAULT_PATH + " HTTP/1.1\r\n")
            .append("Host: ").append(server.getHost()).append(':').append(server.getPort()).append("\r\n")
            .append("Content-Type: ").append(ContentSecurityPolicyController.APPLICATION_REPORTS_JSON).append("\r\n");
        for (String header : headers) {
            request.append(header).append("\r\n");
        }
        return request.append("\r\n").toString().getBytes(StandardCharsets.US_ASCII);
    }

    /**
     * Sends the headers of a chunked request and one chunk larger than the body limit, but not the
     * terminating chunk: a server that buffered the whole body before the controller ran would
     * wait for it until the read times out.
     */
    static void sendUnterminatedChunkOverTheLimit(EmbeddedServer server, Socket socket, String... headers) throws IOException {
        String[] chunked = Arrays.copyOf(headers, headers.length + 1);
        chunked[headers.length] = "Transfer-Encoding: chunked";
        OutputStream out = socket.getOutputStream();
        out.write(headers(server, chunked));
        byte[] chunk = new byte[ContentSecurityPolicyReportBodyReader.MAX_BODY_BYTES + 1024];
        Arrays.fill(chunk, (byte) ' ');
        // A complete batch followed by whitespace must still be checked up to the byte limit.
        chunk[0] = '[';
        chunk[1] = ']';
        out.write((Integer.toHexString(chunk.length) + "\r\n").getBytes(StandardCharsets.US_ASCII));
        out.write(chunk);
        out.write("\r\n".getBytes(StandardCharsets.US_ASCII));
        out.flush();
    }

    /**
     * Returns the status line of the final response, skipping an interim {@code 100 Continue}.
     */
    static String finalStatusLine(Socket socket) throws IOException {
        BufferedReader reader = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII));
        String line = reader.readLine();
        while (line != null && line.startsWith("HTTP/1.1 100 ")) {
            // Skip the interim response and the empty line that ends it.
            reader.readLine();
            line = reader.readLine();
        }
        String status = line;
        assertTrue(status != null && status.startsWith("HTTP/1.1 "), () -> "expected a status line, got " + status);
        return status;
    }
}
