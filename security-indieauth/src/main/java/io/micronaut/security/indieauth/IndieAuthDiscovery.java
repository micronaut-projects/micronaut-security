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
package io.micronaut.security.indieauth;

import io.micronaut.core.util.StringUtils;
import io.micronaut.http.MediaType;
import io.micronaut.scheduling.TaskExecutors;
import jakarta.inject.Named;
import jakarta.inject.Singleton;
import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jspecify.annotations.Nullable;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Scheduler;
import reactor.core.scheduler.Schedulers;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.Charset;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Semaphore;

/**
 * Discovers the authorization server of a profile URL as described in
 * <a href="https://indieauth.spec.indieweb.org/#discovery-by-clients">section 4.1</a> of IndieAuth: the
 * {@code indieauth-metadata} link first, then, if legacy discovery is enabled, the {@code authorization_endpoint} link.
 * Responses are parsed on the blocking executor, not on the event loop. A profile page is parsed only when its
 * {@code Link} headers do not declare the metadata, and no more than twice the number of processors at once.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Singleton
final class IndieAuthDiscovery {

    static final String REL_METADATA = "indieauth-metadata";
    static final String REL_AUTHORIZATION_ENDPOINT = "authorization_endpoint";
    static final String S256 = "S256";

    private static final String ACCEPT_HTML = "text/html, application/xhtml+xml;q=0.9, */*;q=0.1";
    private static final String HTTPS = "https";
    private static final String HTTP = "http";
    private static final String ISSUER = "issuer";
    private static final String AUTHORIZATION_ENDPOINT = "authorization_endpoint";
    private static final String CODE_CHALLENGE_METHODS_SUPPORTED = "code_challenge_methods_supported";

    /**
     * The profile pages parsed at the same time: twice the number of processors.
     */
    final Semaphore parsePermits = new Semaphore(Math.max(2, 2 * Runtime.getRuntime().availableProcessors()));

    private final IndieAuthHttpClient httpClient;
    private final IndieAuthJsonReader jsonReader;
    private final IndieAuthConfiguration configuration;
    private final IndieAuthUrlValidator urlValidator;
    private final Scheduler scheduler;

    IndieAuthDiscovery(IndieAuthHttpClient httpClient,
                       IndieAuthJsonReader jsonReader,
                       IndieAuthConfiguration configuration,
                       IndieAuthUrlValidator urlValidator,
                       @Named(TaskExecutors.BLOCKING) ExecutorService blockingExecutor) {
        this.httpClient = httpClient;
        this.urlValidator = urlValidator;
        this.jsonReader = jsonReader;
        this.configuration = configuration;
        this.scheduler = Schedulers.fromExecutorService(blockingExecutor);
    }

    /**
     * @param profileUrl A canonical profile URL
     * @return The authorization server, or an error if it cannot be discovered
     */
    Mono<IndieAuthServer> discover(URI profileUrl) {
        return discoverUnchecked(profileUrl)
            .map(server -> {
                // both travel in the request cookie and the redirect, which browsers and proxies limit
                if (server.authorizationEndpoint().toString().length() > IndieAuthUrls.MAX_LENGTH
                    || server.issuer() != null && server.issuer().length() > IndieAuthUrls.MAX_LENGTH) {
                    throw new IndieAuthException("The authorization endpoint or the issuer is too long");
                }
                // the browser is sent to the authorization endpoint, and the code is redeemed there
                if (!urlValidator.isAllowed(server.authorizationEndpoint())) {
                    throw new IndieAuthException("The authorization endpoint is not allowed by the IndieAuthUrlValidator");
                }
                return server;
            });
    }

    private Mono<IndieAuthServer> discoverUnchecked(URI profileUrl) {
        return httpClient.get(profileUrl, ACCEPT_HTML)
            .publishOn(scheduler)
            .flatMap(page -> {
                // a Link header takes precedence over the document, so the document is parsed only when needed
                URI metadataUrl = LinkRelExtractor.find(page.links(), null, page.url(), REL_METADATA);
                if (metadataUrl != null) {
                    return metadata(metadataUrl);
                }
                Document document = parseHtml(page);
                metadataUrl = LinkRelExtractor.find(List.of(), document, page.url(), REL_METADATA);
                if (metadataUrl != null) {
                    return metadata(metadataUrl);
                }
                if (!configuration.isLegacyDiscovery()) {
                    return Mono.error(new IndieAuthException("The profile URL declares no indieauth-metadata link"));
                }
                URI authorizationEndpoint = LinkRelExtractor.find(page.links(), document, page.url(), REL_AUTHORIZATION_ENDPOINT);
                if (authorizationEndpoint == null) {
                    return Mono.error(new IndieAuthException("The profile URL declares no indieauth-metadata or authorization_endpoint link"));
                }
                return Mono.just(new IndieAuthServer(null, authorizationEndpoint));
            });
    }

    private Mono<IndieAuthServer> metadata(URI metadataUrl) {
        return httpClient.get(metadataUrl, MediaType.APPLICATION_JSON)
            .publishOn(scheduler)
            .map(resource -> {
                Map<String, Object> metadata = jsonReader.read(resource.body());
                String issuer = string(metadata, ISSUER);
                // the URL the metadata was served from, after redirects
                if (issuer == null || !isValidIssuer(issuer, resource.url())) {
                    throw new IndieAuthException("The metadata has no valid issuer");
                }
                String authorizationEndpoint = string(metadata, AUTHORIZATION_ENDPOINT);
                if (authorizationEndpoint == null) {
                    throw new IndieAuthException("The metadata has no authorization_endpoint");
                }
                if (!(metadata.get(CODE_CHALLENGE_METHODS_SUPPORTED) instanceof List<?> methods) || !methods.contains(S256)) {
                    throw new IndieAuthException("The metadata does not list S256 in code_challenge_methods_supported");
                }
                try {
                    return new IndieAuthServer(issuer, resource.url().resolve(authorizationEndpoint));
                } catch (IllegalArgumentException _) {
                    throw new IndieAuthException("The metadata has an invalid authorization_endpoint");
                }
            });
    }

    /**
     * Section 3.1: the issuer identifier is an https URL without query or fragment, and a prefix of the metadata URL.
     * The prefix is compared on parsed URLs: the same scheme, host and port as the metadata URL, and a path that
     * contains the issuer path as whole segments, so that {@code https://a.example} is not a prefix of
     * {@code https://a.example.evil.net/metadata}, nor {@code https://a.example/as} of {@code https://a.example/as-evil/}.
     */
    private boolean isValidIssuer(String issuer, URI metadataUrl) {
        URI uri;
        try {
            uri = new URI(issuer);
        } catch (URISyntaxException _) {
            return false;
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!HTTPS.equals(scheme) && !(configuration.isAllowHttp() && HTTP.equals(scheme))) {
            return false;
        }
        if (uri.getHost() == null || uri.getRawUserInfo() != null || uri.getRawQuery() != null || uri.getRawFragment() != null) {
            return false;
        }
        if (!scheme.equalsIgnoreCase(metadataUrl.getScheme())
            || !uri.getHost().equalsIgnoreCase(metadataUrl.getHost())
            || uri.getPort() != metadataUrl.getPort()) {
            return false;
        }
        String issuerPath = StringUtils.isEmpty(uri.getRawPath()) ? "/" : uri.getRawPath();
        String prefix = issuerPath.endsWith("/") ? issuerPath : issuerPath + "/";
        String path = StringUtils.isEmpty(metadataUrl.getRawPath()) ? "/" : metadataUrl.getRawPath();
        return path.startsWith(prefix);
    }

    private static @Nullable String string(Map<String, Object> json, String name) {
        return json.get(name) instanceof String value ? value : null;
    }

    private @Nullable Document parseHtml(IndieAuthHttpClient.Resource resource) {
        MediaType contentType = resource.contentType();
        if (contentType == null
            || !(contentType.matches(MediaType.TEXT_HTML_TYPE) || contentType.matches(MediaType.APPLICATION_XHTML_TYPE))) {
            return null;
        }
        // parsing a page of up to max-response-size takes memory and CPU: fail rather than queue under load
        if (!parsePermits.tryAcquire()) {
            throw new IndieAuthException("Too many profile pages are being parsed");
        }
        String charset = contentType.getCharset().map(Charset::name).orElse(null);
        try (InputStream body = new ByteArrayInputStream(resource.body())) {
            return Jsoup.parse(body, charset, resource.url().toString());
        } catch (IOException _) {
            throw new IndieAuthException("The profile page cannot be parsed");
        } finally {
            parsePermits.release();
        }
    }
}
