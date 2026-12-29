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

import org.jspecify.annotations.NonNull;
import io.micronaut.core.util.Toggleable;

/**
 * X.509 authentication configuration.
 *
 * @author Burt Beckwith
 * @since 3.3
 */
public interface X509Configuration extends Toggleable {

    /**
     * The regex must contain exactly one capturing group, which is used to extract the name from the certificate subject DN.
     * Use non-capturing groups {@code (?:...)} for any other group.
     * {@link X509AuthenticationFetcher} throws a {@link io.micronaut.context.exceptions.ConfigurationException} otherwise.
     *
     * @return the Subject Distinguished Name (DN) regex
     */
    @NonNull
    String getSubjectDnRegex();
}
