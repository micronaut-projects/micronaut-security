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

import io.micronaut.context.annotation.DefaultImplementation;
import io.micronaut.core.annotation.Experimental;

import java.net.URI;

/**
 * Decides whether the IndieAuth client may send a request to a URL. Every URL the client requests is checked: the
 * profile URL, each redirect, the metadata document and the authorization endpoint.
 *
 * <p>The default implementation accepts absolute {@code https} URLs (and {@code http} ones when
 * {@code micronaut.security.indieauth.allow-http} is set) without user information, and refuses {@code localhost}
 * and IP literals in loopback, private, link-local, unique-local and shared ranges unless
 * {@code micronaut.security.indieauth.allow-private-addresses} is set. Host names are checked again once resolved.
 * Replace it with {@code @Replaces(IndieAuthUrlValidator.class)} to restrict the hosts further.</p>
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Experimental
@DefaultImplementation(DefaultIndieAuthUrlValidator.class)
public interface IndieAuthUrlValidator {

    /**
     * Checks a URL before the IndieAuth client sends a request to it.
     *
     * @param url An absolute URL
     * @return Whether the IndieAuth client may send a request to the URL
     */
    boolean isAllowed(URI url);
}
