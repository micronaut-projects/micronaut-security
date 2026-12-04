package io.micronaut.security.oauth2.grants;

import io.micronaut.security.oauth2.endpoint.token.request.AccessTokenRequest;
import io.micronaut.core.async.publisher.Publishers;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.security.oauth2.client.ClientPassword;
import org.jspecify.annotations.Nullable;
import org.reactivestreams.Publisher;

public class ReactiveGrantTypeHandlerAdapter implements ReactiveGrantTypeHandler {
    private final GrantTypeHandler delegate;
    public ReactiveGrantTypeHandlerAdapter(GrantTypeHandler delegate) {
        this.delegate = delegate;
    }

    @Override
    public Publisher<HttpResponse<?>> handle(HttpRequest<?> request, AccessTokenRequest accessTokenRequest, @Nullable ClientPassword clientPassword) {
        return Publishers.just(delegate.handle(request, accessTokenRequest, clientPassword));
    }

    @Override
    public String getName() {
        return delegate.getName();
    }
}
