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

import io.micronaut.core.annotation.Experimental;
import io.micronaut.security.oauth2.configuration.OauthConfigurationProperties;

/**
 * Configuration of the default {@link ReactiveClientMetadataHttpClient}. {@code allow-http}, {@code allow-custom-ports} and
 * {@code allow-loopback} each relax one of the protections against server-side request forgery, and are meant for tests
 * and local development only. {@code allow-root-path} relaxes none of them, and may be enabled in production.
 *
 * @since 5.6.0
 */
@Experimental
public interface ClientMetadataHttpClientConfiguration {

    /**
     * The configuration prefix.
     */
    String PREFIX = OauthConfigurationProperties.PREFIX + ".client-metadata";

    /**
     * @return Whether client identifiers with the {@code http} scheme are fetched, in addition to {@code https}.
     */
    boolean isAllowHttp();

    /**
     * @return Whether client identifiers with a port other than the default port of their scheme are fetched.
     */
    boolean isAllowCustomPorts();

    /**
     * The draft allows it for development or testing, when the server itself runs on a loopback address, and only for that
     * address. It must not be enabled in production: a client identifier could then make the server send requests to
     * itself. Only the addresses every listener of the running Netty HTTP server is actually bound to are allowed, and only
     * when all of them are loopback addresses: not before the server starts or after it stops, not with a listener on the
     * wildcard address or on another address, and not without {@code micronaut-http-server-netty}. Otherwise no loopback
     * address is allowed, and a warning is logged. The addresses are checked whenever a connection is opened, and with
     * this setting connections are not reused, so that none outlives the listener it was allowed for.
     *
     * @return Whether hosts with the loopback address of the HTTP server are fetched. Every other forbidden address stays
     * forbidden.
     * @see <a href="https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-10.7">OAuth Client ID Metadata Document, Section 10.7. Server Side Request Forgery (SSRF) Attacks</a>
     */
    boolean isAllowLoopback();

    /**
     * Whether client identifiers whose path is {@code /}, such as the IndieAuth client identifier
     * {@code https://app.example.com/}, are fetched. This deviates from Section 3 of the draft, which requires a path
     * other than {@code /}. IndieAuth requires a path too, but allows {@code /}: the client identifier of an IndieAuth
     * client is often the home page of the application, where it publishes its client metadata. It is meant for
     * authorization servers which also accept IndieAuth client identifiers. Only the rules of the draft are checked:
     * the rules of IndieAuth which the draft does not have, such as a host name which must be a domain name, are left
     * to the caller. It relaxes no protection against server-side request forgery, and may be enabled in production. A
     * client identifier with an empty path, such as {@code https://app.example.com}, stays rejected.
     *
     * @return Whether client identifiers whose path is {@code /} are fetched.
     * @see <a href="https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-3">OAuth Client ID Metadata Document, Section 3. Client Identifier</a>
     * @see <a href="https://indieauth.spec.indieweb.org/#client-identifier">IndieAuth, Client Identifier</a>
     */
    boolean isAllowRootPath();
}
