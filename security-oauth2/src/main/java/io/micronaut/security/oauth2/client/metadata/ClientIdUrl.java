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
package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.core.annotation.Internal;
import io.micronaut.core.util.StringUtils;
import org.jspecify.annotations.Nullable;

import java.net.URI;
import java.net.URISyntaxException;

/**
 * The rules a client identifier must meet to be fetched as a client metadata document. They need no lookup: the addresses
 * of the host are checked by {@link ForbiddenAddresses}, when the connection is made.
 *
 * @since 5.6.0
 */
@Internal
final class ClientIdUrl {

    /**
     * The maximum length of a client identifier.
     */
    static final int MAX_LENGTH = 512;

    private static final String HTTPS = "https";
    private static final String HTTP = "http";
    private static final int HTTPS_PORT = 443;
    private static final int HTTP_PORT = 80;
    private static final int MAX_PORT = 65535;
    private static final String PATH_OTHER_THAN_ROOT_REQUIRED = "The client identifier URL has no path; the client metadata document must be published at a path such as /client-metadata.json";
    private static final String PATH_REQUIRED = "The client identifier URL has no path; it must have at least the path /";

    private ClientIdUrl() {
    }

    /**
     * @param clientId The client identifier
     * @param configuration The client metadata configuration
     * @return A message saying why the client identifier is not a valid client metadata document URL, or {@code null}
     * if it is an absolute URL with an allowed scheme and port, a host and a path other than {@code /} (or the path
     * {@code /} with {@code allow-root-path}), without user information, fragment, dot path segments or query.
     */
    static @Nullable String validate(@Nullable String clientId, ClientMetadataHttpClientConfiguration configuration) {
        if (clientId == null || clientId.isEmpty()) {
            return "The client identifier is empty; it must be the URL of the client metadata document";
        }
        if (clientId.length() > MAX_LENGTH) {
            return "The client identifier must not be longer than " + MAX_LENGTH + " characters";
        }
        URI uri;
        try {
            uri = new URI(clientId);
        } catch (URISyntaxException _) {
            return "The client identifier is not a valid URL; it must be the URL of the client metadata document";
        }
        boolean http = HTTP.equalsIgnoreCase(uri.getScheme());
        if (!HTTPS.equalsIgnoreCase(uri.getScheme()) && !(http && configuration.isAllowHttp())) {
            return configuration.isAllowHttp()
                ? "The client identifier must be an absolute http or https URL"
                : "The client identifier must be an absolute https URL";
        }
        if (StringUtils.isEmpty(uri.getHost())) {
            return "The client identifier URL has no host";
        }
        if (!isAllowedPort(uri.getPort(), http ? HTTP_PORT : HTTPS_PORT, configuration.isAllowCustomPorts())) {
            return "The client identifier URL has a port which is not allowed";
        }
        return validateComponents(uri, configuration.isAllowRootPath());
    }

    private static boolean isAllowedPort(int port, int defaultPort, boolean allowCustomPorts) {
        return port == -1 || port == defaultPort || allowCustomPorts && port > 0 && port <= MAX_PORT;
    }

    private static @Nullable String validateComponents(URI uri, boolean allowRootPath) {
        if (uri.getRawUserInfo() != null) {
            return "The client identifier URL must not contain user information";
        }
        if (uri.getRawFragment() != null) {
            return "The client identifier URL must not contain a fragment";
        }
        if (StringUtils.isEmpty(uri.getPath())) {
            return allowRootPath ? PATH_REQUIRED : PATH_OTHER_THAN_ROOT_REQUIRED;
        }
        if (!allowRootPath && uri.getPath().equals("/")) {
            return PATH_OTHER_THAN_ROOT_REQUIRED;
        }
        if (hasDotSegment(uri.getPath())) {
            return "The client identifier URL must not contain '.' or '..' path segments";
        }
        if (uri.getRawQuery() != null) {
            return "The client identifier URL must not contain a query";
        }
        return null;
    }

    private static boolean hasDotSegment(String path) {
        for (String segment : path.split("/", -1)) {
            if (segment.equals(".") || segment.equals("..")) {
                return true;
            }
        }
        return false;
    }
}
