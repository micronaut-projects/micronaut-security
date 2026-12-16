/*
 * Copyright 2017-2024 original authors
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
package io.micronaut.security.authentication;

import io.micronaut.core.annotation.Creator;
import org.jspecify.annotations.Nullable;
import io.micronaut.serde.annotation.Serdeable;
import jakarta.validation.constraints.NotBlank;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.Serializable;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 *
 * @author Sergio del Amo
 * @since 1.0
 */
@Serdeable
public class UsernamePasswordCredentials implements Serializable, AuthenticationRequest<String, String> {
    private static final Logger LOG = LoggerFactory.getLogger(UsernamePasswordCredentials.class);
    private static final String DELIMITER = ":";

    @NotBlank
    private String username;

    @NotBlank
    private String password;

    /**
     *
     * @param username e.g. admin
     * @param password raw password
     */
    @Creator
    public UsernamePasswordCredentials(String username, String password) {
        this.username = username;
        this.password = password;
    }

    /**
     * Default constructor.
     */
    public UsernamePasswordCredentials() {
    }

    /**
     * Decodes the credentials of the HTTP Basic authentication scheme: the Base64 encoding of the username and the
     * password joined by a colon. The credentials are split at the first colon; hence, the password may contain colons.
     *
     * @param credentials Base64 encoded credentials, without the {@code Basic} scheme prefix
     * @return The decoded credentials, or {@code null} if the value is not valid Base64 or it does not contain a colon.
     * @see <a href="https://www.rfc-editor.org/rfc/rfc7617#section-2">RFC 7617 - The 'Basic' Authentication Scheme</a>
     * @since 5.6.0
     */
    @Nullable
    public static UsernamePasswordCredentials decodeBase64(String credentials) {
        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(credentials);
        } catch (IllegalArgumentException e) {
            if (LOG.isDebugEnabled()) {
                LOG.debug("Error while trying to Base 64 decode the basic auth credentials");
            }
            return null;
        }
        String token = new String(decoded, StandardCharsets.UTF_8);
        int index = token.indexOf(DELIMITER);
        if (index == -1) {
            if (LOG.isDebugEnabled()) {
                LOG.debug("Bad format of the basic auth header - Delimiter : not found");
            }
            return null;
        }
        return new UsernamePasswordCredentials(token.substring(0, index), token.substring(index + DELIMITER.length()));
    }

    /**
     * username getter.
     * @return e.g. admin
     */
    @Nullable
    public String getUsername() {
        return username;
    }

    /**
     * username setter.
     * @param username e.g. admin
     */
    public void setUsername(@Nullable String username) {
        this.username = username;
    }

    /**
     * password getter.
     * @return raw password
     */
    @Nullable
    public String getPassword() {
        return password;
    }

    /**
     * password setter.
     * @param password raw password
     */
    public void setPassword(@Nullable String password) {
        this.password = password;
    }

    @Override
    @Nullable
    public String getIdentity() {
        return getUsername();
    }

    /**
     * Returns password conforming to {@link AuthenticationRequest} blueprint.
     * @return secret string.
     */
    @Override
    @Nullable
    public String getSecret() {
        return getPassword();
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (o == null || getClass() != o.getClass()) {
            return false;
        }

        UsernamePasswordCredentials that = (UsernamePasswordCredentials) o;

        if (username != null ? !username.equals(that.username) : that.username != null) {
            return false;
        }
        return password != null ? password.equals(that.password) : that.password == null;
    }

    @Override
    public int hashCode() {
        int result = username != null ? username.hashCode() : 0;
        result = 31 * result + (password != null ? password.hashCode() : 0);
        return result;
    }
}
