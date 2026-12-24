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
package io.micronaut.security.oauth2.metadata;

import io.micronaut.context.annotation.Requires;
import io.micronaut.core.util.StringUtils;
import io.micronaut.http.annotation.Controller;
import io.micronaut.http.annotation.Get;
import io.micronaut.security.annotation.Secured;
import io.micronaut.security.rules.SecurityRule;

/**
 * Controller that exposes the OAuth 2.0 Authorization Server Metadata document.
 *
 * @author Sergio del Amo
 * @see <a href="https://www.rfc-editor.org/rfc/rfc8414">RFC 8414: OAuth 2.0 Authorization Server Metadata</a>
 * @since 5.6.0
 */
@Requires(property = OauthAuthorizationServerControllerConfigurationProperties.PREFIX + ".enabled", notEquals = StringUtils.FALSE, defaultValue = "" + OauthAuthorizationServerControllerConfigurationProperties.DEFAULT_ENABLED)
@Requires(classes = Controller.class)
@Requires(beans = OauthAuthorizationServerMetadata.class)
@Controller("${" + OauthAuthorizationServerControllerConfigurationProperties.PREFIX + ".path:" + OauthAuthorizationServerControllerConfigurationProperties.DEFAULT_PATH + "}")
@Secured(SecurityRule.IS_ANONYMOUS)
public class OauthAuthorizationServerController {

    private final OauthAuthorizationServerMetadata authorizationServerMetadata;

    public OauthAuthorizationServerController(OauthAuthorizationServerMetadata authorizationServerMetadata) {
        this.authorizationServerMetadata = authorizationServerMetadata;
    }

    /**
     * @return The OAuth 2.0 Authorization Server Metadata document
     */
    @Get
    public OauthAuthorizationServerMetadata authorizationServerMetadata() {
        return authorizationServerMetadata;
    }
}
