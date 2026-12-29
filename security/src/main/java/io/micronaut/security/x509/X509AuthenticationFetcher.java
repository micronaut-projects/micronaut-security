/*
 * Copyright 2017-2022 original authors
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
package io.micronaut.security.x509;

import io.micronaut.context.annotation.Requires;
import io.micronaut.context.exceptions.ConfigurationException;
import io.micronaut.core.util.StringUtils;
import io.micronaut.http.HttpRequest;
import io.micronaut.security.authentication.Authentication;
import io.micronaut.security.filters.AuthenticationFetcher;
import io.micronaut.security.token.TokenAuthenticationFetcher;
import jakarta.inject.Singleton;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.jspecify.annotations.NonNull;
import org.reactivestreams.Publisher;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import reactor.core.publisher.Mono;

/**
 * Creates an Authentication if an X.509 client certificate is present and a
 * name (CN) can be extracted.
 *
 * @author Burt Beckwith
 * @since 3.3
 */
@Requires(classes = HttpRequest.class)
@Singleton
public class X509AuthenticationFetcher implements AuthenticationFetcher<HttpRequest<?>> {

    /**
     * The order of the fetcher.
     */
    public static final int ORDER = TokenAuthenticationFetcher.ORDER - 200;

    private static final Logger LOG = LoggerFactory.getLogger(X509AuthenticationFetcher.class);

    private final Pattern subjectDnPattern;

    /**
     *
     * @param x509Configuration x509 configuration
     * @throws ConfigurationException if the subject DN regex is not a valid regular expression with exactly one capturing group
     */
    public X509AuthenticationFetcher(X509Configuration x509Configuration) {
        subjectDnPattern = X509Utils.compileSubjectDnRegex(x509Configuration.getSubjectDnRegex());
    }

    @Override
    public int getOrder() {
        return ORDER;
    }

    @Override
    public Publisher<Authentication> fetchAuthentication(HttpRequest<?> request) {
        return Mono.create(emitter -> {
            Optional<Authentication> authentication = createAuthentication(request);
            if (authentication.isPresent()) {
                emitter.success(authentication.get());
            } else {
                emitter.success();
            }

        });
    }

    /**
     * Creates an {@link X509Authentication} from information in an {@link X509Certificate}
     * if one is present in the request.
     *
     * @param request the request
     * @return the authentication if the certificate exists and contains a valid name
     */
    @NonNull
    protected Optional<Authentication> createAuthentication(HttpRequest<?> request) {
        Optional<Certificate> optionalCertificate = request.getCertificate();
        if (optionalCertificate.isPresent()) {
            Certificate certificate = optionalCertificate.get();
            if (certificate instanceof X509Certificate) {
                return createX509Authentication((X509Certificate) certificate);
            }
        }
        return Optional.empty();
    }

    /**
     * Creates an {@link X509Authentication} from information in an {@link X509Certificate}.
     *
     * @param certificate the certificate
     * @return the authentication if the certificate contains a valid name
     */
    @NonNull
    protected Optional<Authentication> createX509Authentication(@NonNull X509Certificate certificate) {
        return extractName(certificate)
                .map(name -> new X509Authentication(name, certificate));
    }

    /**
     * Extracts the name from the certificate using the subject DN regex.
     * An empty or whitespace-only name, or a capturing group which does not take part in the match, is treated as no name.
     * The check applies to the RFC 2253 form of the subject DN, so an escaped space ({@code \ }) is not treated as blank.
     *
     * @param certificate the client certificate
     * @return the name if found and not blank
     */
    @NonNull
    protected Optional<String> extractName(@NonNull X509Certificate certificate) {
        String subjectDN = certificate.getSubjectX500Principal().getName();

        Matcher matcher = subjectDnPattern.matcher(subjectDN);
        if (!matcher.find()) {
            if (LOG.isDebugEnabled()) {
                LOG.debug("Client certificate subject DN [{}] did not match {} [{}]; the certificate is not authenticated",
                    forLog(subjectDN), X509ConfigurationProperties.SUBJECT_DN_REGEX_PROPERTY, subjectDnPattern.pattern());
            }
            return Optional.empty();
        }
        String name = matcher.group(1);
        if (!StringUtils.hasText(name)) {
            if (LOG.isDebugEnabled()) {
                LOG.debug("{} [{}] matched client certificate subject DN [{}] but captured no name; the certificate is not authenticated",
                    X509ConfigurationProperties.SUBJECT_DN_REGEX_PROPERTY, subjectDnPattern.pattern(), forLog(subjectDN));
            }
            return Optional.empty();
        }
        return Optional.of(name);
    }

    /**
     * Escapes the characters of a certificate subject DN, which the certificate holder controls, that could forge log
     * lines, send terminal escape sequences or reorder the text: ISO control characters, format characters such as
     * bidirectional overrides, and line and paragraph separators.
     *
     * @param value the value to log
     * @return the value with every such character replaced by the Unicode escapes of its UTF-16 code units
     */
    private static String forLog(String value) {
        StringBuilder sb = new StringBuilder(value.length());
        value.codePoints().forEach(codePoint -> {
            if (mustBeEscapedInLog(codePoint)) {
                for (char c : Character.toChars(codePoint)) {
                    sb.append(String.format("\\u%04X", (int) c));
                }
            } else {
                sb.appendCodePoint(codePoint);
            }
        });
        return sb.toString();
    }

    private static boolean mustBeEscapedInLog(int codePoint) {
        int type = Character.getType(codePoint);
        return Character.isISOControl(codePoint)
            || type == Character.FORMAT
            || type == Character.LINE_SEPARATOR
            || type == Character.PARAGRAPH_SEPARATOR;
    }
}
