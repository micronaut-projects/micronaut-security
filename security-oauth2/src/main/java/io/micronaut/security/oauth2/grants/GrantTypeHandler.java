package io.micronaut.security.oauth2.grants;

import io.micronaut.security.oauth2.endpoint.token.request.AccessTokenRequest;
import io.micronaut.core.naming.Named;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.security.oauth2.client.ClientPassword;
import org.jspecify.annotations.Nullable;


public interface GrantTypeHandler extends Named {
    String GRANT_TYPE = "grant_type";

    HttpResponse<?> handle(HttpRequest<?> request, AccessTokenRequest accessTokenRequest, @Nullable ClientPassword clientPassword);

    default String getGrantType() {
        return getName();
    }
}
