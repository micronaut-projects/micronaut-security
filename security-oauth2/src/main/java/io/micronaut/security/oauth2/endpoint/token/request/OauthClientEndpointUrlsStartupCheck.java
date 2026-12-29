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
package io.micronaut.security.oauth2.endpoint.token.request;

import io.micronaut.context.BeanContext;
import io.micronaut.context.BeanProvider;
import io.micronaut.context.annotation.Requires;
import io.micronaut.context.event.ApplicationEventListener;
import io.micronaut.context.event.StartupEvent;
import io.micronaut.core.annotation.Internal;
import io.micronaut.security.oauth2.configuration.OauthClientConfiguration;
import io.micronaut.security.oauth2.configuration.OpenIdClientConfiguration;
import io.micronaut.security.oauth2.configuration.endpoints.EndpointConfiguration;
import io.micronaut.security.utils.EndpointUrlUtils;
import jakarta.inject.Singleton;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.List;

/**
 * Logs a warning at startup for each token or authorization endpoint url of an enabled OAuth 2.0 client which is not an
 * absolute {@code http} or {@code https} url. A url without a scheme is not reported when a service named after the client
 * exists: a relative token endpoint url is resolved against that service. A relative token endpoint url is not reported
 * either when the token endpoint client may resolve it in another way, for example against the base url of a caller-supplied
 * HTTP client. Only the configured values are checked: the OpenID provider metadata is not fetched. Nothing is checked when
 * the application uses another {@link TokenEndpointClient} than {@link DefaultTokenEndpointClient}. The check runs once the
 * context has started, so that logger levels set in configuration apply, and never fails the startup.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Internal
@Singleton
@Requires(beans = DefaultTokenEndpointClient.class)
final class OauthClientEndpointUrlsStartupCheck implements ApplicationEventListener<StartupEvent> {

    private static final Logger LOG = LoggerFactory.getLogger(OauthClientEndpointUrlsStartupCheck.class);

    private final List<OauthClientConfiguration> clientConfigurations;
    private final BeanProvider<TokenEndpointClient> tokenEndpointClientProvider;
    private final BeanContext beanContext;

    OauthClientEndpointUrlsStartupCheck(List<OauthClientConfiguration> clientConfigurations,
                                        BeanProvider<TokenEndpointClient> tokenEndpointClientProvider,
                                        BeanContext beanContext) {
        this.clientConfigurations = clientConfigurations;
        this.tokenEndpointClientProvider = tokenEndpointClientProvider;
        this.beanContext = beanContext;
    }

    @Override
    public void onApplicationEvent(StartupEvent event) {
        // without an enabled client there is nothing to check: do not create the token endpoint client
        if (clientConfigurations.stream().noneMatch(OauthClientEndpointUrlsStartupCheck::isEnabled)) {
            return;
        }
        DefaultTokenEndpointClient tokenEndpointClient = defaultTokenEndpointClient();
        if (tokenEndpointClient == null) {
            return;
        }
        for (OauthClientConfiguration clientConfiguration : clientConfigurations) {
            try {
                check(clientConfiguration, tokenEndpointClient);
            } catch (RuntimeException e) {
                LOG.debug("Could not check the endpoint urls of an OAuth 2.0 client", e);
            }
        }
    }

    private static boolean isEnabled(@NonNull OauthClientConfiguration clientConfiguration) {
        try {
            return clientConfiguration.isEnabled();
        } catch (RuntimeException _) {
            // let the per-client check decide, it never fails the startup
            return true;
        }
    }

    /**
     * @return The token endpoint client the application uses, if it is a {@link DefaultTokenEndpointClient}. A bean which
     * replaces {@link DefaultTokenEndpointClient} may handle urls differently, so its configuration is not judged.
     */
    @Nullable
    private DefaultTokenEndpointClient defaultTokenEndpointClient() {
        try {
            return tokenEndpointClientProvider.get() instanceof DefaultTokenEndpointClient client ? client : null;
        } catch (RuntimeException e) {
            LOG.debug("Could not resolve the token endpoint client to check the endpoint urls of the OAuth 2.0 clients", e);
            return null;
        }
    }

    private void check(@NonNull OauthClientConfiguration clientConfiguration,
                       @NonNull DefaultTokenEndpointClient tokenEndpointClient) {
        if (!clientConfiguration.isEnabled()) {
            return;
        }
        String name = clientConfiguration.getName();
        String tokenUrl = clientConfiguration.getToken().flatMap(EndpointConfiguration::getUrl).orElse(null);
        String openIdTokenUrl = clientConfiguration.getOpenid()
            .flatMap(OpenIdClientConfiguration::getToken)
            .flatMap(EndpointConfiguration::getUrl)
            .orElse(null);
        // a relative token url is resolved against the service named after the client, if the token client does so
        boolean relativeTokenUrlResolvable = !tokenEndpointClient.resolvesRelativeUrlsAgainstNamedServices() || hasNamedService(name);
        if (isInvalidUrl(tokenUrl, relativeTokenUrlResolvable) && LOG.isWarnEnabled()) {
            LOG.warn(EndpointUrlMessages.tokenUrlWarning(tokenUrl, name, EndpointUrlMessages.setting(clientConfiguration, EndpointUrlMessages.TOKEN_URL)));
        }
        if (isInvalidUrl(openIdTokenUrl, relativeTokenUrlResolvable) && LOG.isWarnEnabled()) {
            LOG.warn(EndpointUrlMessages.tokenUrlWarning(openIdTokenUrl, name, EndpointUrlMessages.setting(clientConfiguration, EndpointUrlMessages.OPENID_TOKEN_URL)));
        }
        String authorizationUrl = clientConfiguration.getAuthorization().flatMap(EndpointConfiguration::getUrl).orElse(null);
        String openIdAuthorizationUrl = clientConfiguration.getOpenid()
            .flatMap(OpenIdClientConfiguration::getAuthorization)
            .flatMap(EndpointConfiguration::getUrl)
            .orElse(null);
        // relative urls are not reported when a service is named after the client
        boolean relativeAuthorizationUrlAccepted = hasNamedService(name);
        if (isInvalidUrl(authorizationUrl, relativeAuthorizationUrlAccepted) && LOG.isWarnEnabled()) {
            LOG.warn(EndpointUrlMessages.authorizationUrlWarning(authorizationUrl, name, EndpointUrlMessages.setting(clientConfiguration, EndpointUrlMessages.AUTHORIZATION_URL)));
        }
        if (isInvalidUrl(openIdAuthorizationUrl, relativeAuthorizationUrlAccepted) && LOG.isWarnEnabled()) {
            LOG.warn(EndpointUrlMessages.authorizationUrlWarning(openIdAuthorizationUrl, name, EndpointUrlMessages.setting(clientConfiguration, EndpointUrlMessages.OPENID_AUTHORIZATION_URL)));
        }
    }

    private boolean hasNamedService(@NonNull String name) {
        return DefaultTokenEndpointClient.hasNamedService(beanContext, name);
    }

    private static boolean isInvalidUrl(@Nullable String url, boolean relativeUrlAccepted) {
        if (url == null || EndpointUrlUtils.isAbsoluteHttpUrl(url)) {
            return false;
        }
        return EndpointUrlUtils.hasScheme(url) || !relativeUrlAccepted;
    }
}
