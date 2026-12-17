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
import io.micronaut.core.async.annotation.SingleResult;
import org.reactivestreams.Publisher;
import reactor.core.publisher.Mono;

import java.util.List;

/**
 * Reactive HTTP client that fetches the {@link ClientMetadata} document of an OAuth 2.0 client, as described by the
 * OAuth Client ID Metadata Document draft.
 *
 * <p>The client identifier usually comes from an unauthenticated request. The default implementation, which requires the
 * Netty HTTP client, enforces:</p>
 * <ul>
 *     <li>The client identifier is an absolute {@code https} URL with a host and a path other than {@code /}, without user information,
 *     fragment, query, or {@code .} and {@code ..} path segments, with the default port, and of at most 512
 *     characters. Section 3 of the draft requires the scheme and the path, and forbids user information, fragments and dot
 *     segments. It allows a port, and discourages a query: rejecting them is stricter. With {@code allow-root-path}, the
 *     path {@code /} is accepted too, for IndieAuth client identifiers, which deviates from Section 3; an empty path
 *     stays rejected.</li>
 *     <li>No address of the host is loopback, private, link-local, shared, multicast, reserved, or another special-use address
 *     of RFC 6890, as Section 10.7 of the draft requires. The connection is made to the address that was checked, so a
 *     second DNS answer cannot replace it. TLS still verifies the host name. NAT64 addresses (64:ff9b::/96) are special-use
 *     addresses too, so hosts with only IPv4 addresses cannot be fetched from IPv6-only networks with DNS64.</li>
 *     <li>No HTTP proxy is used, because it would resolve the host itself. The bean fails to be created if the default
 *     HTTP client configuration has a proxy.</li>
 *     <li>Redirects are not followed (Section 6).</li>
 *     <li>Each request uses a new HTTP/1.1 connection, regardless of the default client's HTTP version and pooling settings.
 *     Only a {@code GET} request for the client identifier is sent, without a body, and with no other headers than
 *     {@code Host}, {@code Accept} and {@code Connection}. This is checked after the client filters of the application ran.
 *     A connection is only made to the host of the client identifier, and a filter which replaces the request by another
 *     request makes the fetch fail.</li>
 *     <li>The status is 200, and the response has one {@code Content-Type} field whose value is one media type,
 *     {@code application/json} or {@code application/*+json}, parsed with the grammar of RFC 9110 (Section 4).</li>
 *     <li>The document is a single JSON object in UTF-8, as defined by RFC 8259, with only whitespace before and after it
 *     and at most 64 levels of nested values. A byte order mark, a second value and extensions of JSON, such as comments
 *     and trailing commas, are rejected, also if the JSON mapper of the application accepts them.</li>
 *     <li>The properties of the document have the JSON type they are defined with.</li>
 *     <li>The {@code client_id} of the document is equal to the client identifier, using simple string comparison (Section 4).</li>
 *     <li>An inline {@code jwks} is a JWK Set: an object with a {@code keys} array of objects, each with a string
 *     {@code kty} (RFC 7517, Sections 4.1 and 5).</li>
 *     <li>No key of {@code jwks} has private key material (the private members of the IANA JSON Web Key Parameters
 *     registry: {@code d}, {@code p}, {@code q}, {@code dp}, {@code dq}, {@code qi}, {@code oth}, {@code k} and
 *     {@code priv}), and the document does not have both {@code jwks} and {@code jwks_uri}, even if one is {@code null}
 *     (Section 4.1).</li>
 *     <li>When the document has both {@code token_endpoint_auth_method} and {@code token_endpoint_auth_methods_supported},
 *     the method is one of the methods supported (Section 5).</li>
 *     <li>When both signing properties are present, {@code token_endpoint_auth_signing_alg} must appear in
 *     {@code token_endpoint_auth_signing_alg_values_supported} (OpenID Connect RP Metadata Choices, Section 2).
 *     Neither property may specify {@code none}, regardless of case.</li>
 *     <li>The document contains no shared secret, as Section 4.1 of the draft requires: no {@code client_secret} or
 *     {@code client_secret_expires_at}, whatever their value, no symmetric ({@code oct}) key in {@code jwks}, and neither
 *     {@code token_endpoint_auth_method} nor {@code token_endpoint_auth_methods_supported} names a method based on a
 *     shared secret ({@code client_secret_basic}, {@code client_secret_post}, {@code client_secret_jwt}, or any other
 *     which starts with {@code client_secret_}). Methods are case-sensitive, and other unknown methods are accepted.</li>
 *     <li>The checks for shared secrets and private keys include language-tagged variants such as
 *     {@code client_secret#fr}, {@code token_endpoint_auth_method#fr} and {@code jwks#fr}, although RFC 7591,
 *     Section 2.2 tags only human-readable values. These checks run on the document before it is read as
 *     {@link ClientMetadata}, which drops the properties it does not model.</li>
 *     <li>The document is at most 64 KiB. Compressed responses are not decompressed.</li>
 *     <li>A fetch takes at most 5 seconds, including the DNS lookup. The connect and read timeouts are at most 3 seconds,
 *     and idle connections are closed after at most 5 seconds. A stricter setting of the default HTTP client
 *     configuration is kept.</li>
 *     <li>At most 64 fetches are in flight. DNS lookups run on 16 threads, not on the event loop, and at most 64 wait for
 *     one. A lookup is not interrupted when its fetch times out: a name server which does not answer holds a thread for
 *     as long as the resolver of the operating system waits, often 10 to 30 seconds, so that one or two such fetches
 *     per second make every other one fail. The number of connection pools the HTTP client keeps is bounded.</li>
 * </ul>
 *
 * <p>{@link ClientMetadataHttpClientConfiguration} relaxes the scheme, the port and the loopback rules, for tests and
 * local development. Section 10.7 forbids to allow loopback addresses in production, and in development allows only
 * the loopback address the server itself runs on: {@code allow-loopback} allows only the addresses every listener of
 * the running Netty HTTP server is bound to, when all of them are loopback addresses, and nothing without the Netty
 * HTTP server.</p>
 *
 * <p>{@link ClientMetadataHttpClientConfiguration} also relaxes the path rule for IndieAuth client identifiers
 * ({@code allow-root-path}); unlike the other settings, this may be enabled in production.</p>
 *
 * <p>It leaves these to the caller:</p>
 * <ul>
 *     <li>Restricting the hosts, for example to a list of allowed domains, and limiting the rate of fetches, also to
 *     protect the availability of this client against slow hosts and name servers.</li>
 *     <li>Internal services which have a public address, such as those only a firewall protects.</li>
 *     <li>The settings of the default HTTP client, which also apply to these requests, except for TLS: the default
 *     implementation verifies certificates with the trusted certificates of the JDK and presents no client certificate,
 *     whatever the TLS settings of the default HTTP client.
 *     Its client filters run too, but do not change what is sent: see above. A filter can still send a request of its own
 *     with another HTTP client, or answer instead of the host. Its settings to log requests and responses apply too.
 *     So do the {@code NettyClientCustomizer} beans of the application, which can change how the connections are made and
 *     what is written to them.</li>
 *     <li>Choosing the authentication method. A document with neither {@code token_endpoint_auth_method} nor
 *     {@code token_endpoint_auth_methods_supported} must not be read as {@code client_secret_basic}, the default of RFC
 *     7591: Section 5 of the draft requires {@code none}. Rejecting client assertions not signed with
 *     {@code token_endpoint_auth_signing_alg} is left to the caller too.</li>
 *     <li>Verifying the {@code software_statement}, which {@link ClientMetadata#softwareStatement()} returns as it is in the
 *     document, neither verified nor decoded, and applying the restrictions of Section 4.1 to its claims (Section 4.3).</li>
 *     <li>The contents of the document at {@code jwks_uri}, which Section 4.1 of the draft also restricts, and requiring
 *     {@code jwks} or {@code jwks_uri} for {@code private_key_jwt} (Section 5).</li>
 *     <li>Validating the {@code redirect_uris} and the other metadata values. Their URLs, such as {@code logo_uri} and
 *     {@code jwks_uri}, are not fetched or checked.</li>
 *     <li>Caching the document. Use {@link #clientMetadataResponse(String)} to obtain its cache directives.</li>
 *     <li>Not echoing the details of an {@link InvalidClientMetadataException} to unauthenticated users.</li>
 * </ul>
 *
 * @see ClientMetadataHttpClient
 * @see <a href="https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03">OAuth Client ID Metadata Document, draft 03</a>
 * @since 5.6.0
 */
@Experimental
public interface ReactiveClientMetadataHttpClient {

    /**
     * Fetches the client metadata document published at the client identifier URL.
     *
     * @param clientId The client identifier, which is the URL of the client metadata document.
     * @return A publisher that emits the client metadata, whose {@link ClientMetadata#clientId()} is equal to
     * {@code clientId}. It never completes without emitting. It signals an {@link InvalidClientMetadataException}
     * if the client identifier is not allowed, the document cannot be fetched or read, or its {@code client_id} is
     * missing or not equal to the client identifier; see {@link InvalidClientMetadataException#getReason()}.
     */
    @SingleResult
    Publisher<ClientMetadata> clientMetadata(String clientId);

    /**
     * Fetches the same document as {@link #clientMetadata(String)} with the response's {@code Cache-Control},
     * {@code Age} and {@code Date} headers. Implementations that only supply metadata return an empty list
     * of directives and {@code null} for the age and date.
     *
     * @param clientId The URL of the client metadata document
     * @return A publisher that emits the metadata and cache directives together or signals the same error as
     *         {@link #clientMetadata(String)}
     * @since 5.6.0
     */
    @SingleResult
    default Publisher<ClientMetadataResponse> clientMetadataResponse(String clientId) {
        return Mono.from(clientMetadata(clientId)).map(metadata -> new ClientMetadataResponse(metadata, List.of()));
    }
}
