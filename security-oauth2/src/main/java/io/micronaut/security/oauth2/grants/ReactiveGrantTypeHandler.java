package io.micronaut.security.oauth2.grants;

import io.micronaut.security.oauth2.endpoint.token.request.AccessTokenRequest;
import io.micronaut.core.async.annotation.SingleResult;
import io.micronaut.core.naming.Named;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import org.jspecify.annotations.Nullable;
import org.reactivestreams.Publisher;
import io.micronaut.security.oauth2.client.ClientPassword;

public interface ReactiveGrantTypeHandler extends Named {

    @SingleResult
    Publisher<HttpResponse<?>> handle(HttpRequest<?> request, AccessTokenRequest accessTokenRequest, @Nullable ClientPassword clientPassword);

    default String getGrantType() {
        return getName();
    }
}
