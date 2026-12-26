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
package io.micronaut.security.utils;

import io.micronaut.core.annotation.Internal;
import io.micronaut.discovery.exceptions.NoAvailableServiceException;
import io.micronaut.http.client.exceptions.HttpClientException;
import io.micronaut.http.client.exceptions.HttpClientResponseException;
import io.micronaut.http.client.exceptions.NoHostException;
import org.jspecify.annotations.NonNull;

import java.util.function.BooleanSupplier;

/**
 * Tells whether a failure of the Micronaut HTTP client is caused by an endpoint url which is not an absolute
 * {@code http} or {@code https} url. It is kept apart from {@link EndpointUrlUtils} because it needs the HTTP client classes.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Internal
public final class EndpointUrlFailures {

    private EndpointUrlFailures() {
    }

    /**
     * <ul>
     *     <li>A url without a scheme, such as {@code idp.example.com/token}, is resolved against the load balancer of the
     *     client: without a server the client fails with a {@link NoAvailableServiceException}, without a load balancer
     *     with a {@link NoHostException}.</li>
     *     <li>A url with a scheme, such as {@code localhost:8080/token}, is sent as is: the client fails with a
     *     {@link NoHostException}, or with a {@link NullPointerException} when the url is opaque, because it has no path.
     *     An {@code http} or {@code https} url without a host may fail with any other client exception, for example an
     *     invalid port for {@code https://user:password@/token}.</li>
     * </ul>
     *
     * @param error The failure of the request
     * @param url The endpoint url
     * @param relativeUrlResolvable Whether a url without a scheme may be resolved by something else than the url itself,
     *                              for example a service named after the provider. Called only for such a url.
     * @return Whether the failure is caused by the url
     */
    public static boolean isCausedByUrl(@NonNull Throwable error,
                                        @NonNull String url,
                                        @NonNull BooleanSupplier relativeUrlResolvable) {
        if (!EndpointUrlUtils.hasScheme(url)) {
            return (error instanceof NoAvailableServiceException || error instanceof NoHostException)
                && !relativeUrlResolvable.getAsBoolean();
        }
        if (EndpointUrlUtils.isAbsoluteHttpUrl(url)) {
            return false;
        }
        return error instanceof NoHostException
            || error instanceof NullPointerException
            || isHostlessHttpUrlFailure(error, url);
    }

    /**
     * The message of a failure may echo a part of the url which messages hide. For example, for
     * {@code https://user:password@/token} the client fails with {@code URI specifies an invalid port: password@}.
     *
     * @param error The failure of the request, for which {@link #isCausedByUrl} is {@code true}
     * @param url The endpoint url
     * @return Whether the failure may be shown, as a cause or in a log, next to a message about the url
     */
    public static boolean isSafeToShow(@NonNull Throwable error, @NonNull String url) {
        return !isHostlessHttpUrlFailure(error, url);
    }

    /**
     * An {@code http} or {@code https} url without a host, such as {@code https://user:password@/token}, may fail with
     * any client exception, for example an invalid port, before a connection is attempted.
     */
    private static boolean isHostlessHttpUrlFailure(@NonNull Throwable error, @NonNull String url) {
        String scheme = EndpointUrlUtils.scheme(url);
        return scheme != null
            && (scheme.equalsIgnoreCase("http") || scheme.equalsIgnoreCase("https"))
            && !EndpointUrlUtils.isAbsoluteHttpUrl(url)
            && error instanceof HttpClientException
            && !(error instanceof NoHostException)
            && !(error instanceof HttpClientResponseException);
    }
}
