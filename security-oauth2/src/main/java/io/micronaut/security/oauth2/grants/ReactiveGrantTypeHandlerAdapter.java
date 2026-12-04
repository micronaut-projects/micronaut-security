package io.micronaut.security.oauth2.grants;

import io.micronaut.core.async.publisher.Publishers;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import org.reactivestreams.Publisher;
import java.util.Map;

public class ReactiveGrantTypeHandlerAdapter implements ReactiveGrantTypeHandler {
    private final GrantTypeHandler delegate;
    public ReactiveGrantTypeHandlerAdapter(GrantTypeHandler delegate) {
        this.delegate = delegate;
    }

    @Override
    public Publisher<HttpResponse<?>> handle(HttpRequest<?> request, Map<String, Object> body, ClientPassword clientPassword) {
        return Publishers.just(delegate.handle(request, body, clientPassword));
    }

    @Override
    public String getName() {
        return delegate.getName();
    }
}
