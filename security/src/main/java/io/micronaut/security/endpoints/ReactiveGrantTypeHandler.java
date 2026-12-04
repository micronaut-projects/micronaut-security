package io.micronaut.security.endpoints;

import io.micronaut.core.async.annotation.SingleResult;
import io.micronaut.core.naming.Named;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import org.reactivestreams.Publisher;

import java.util.Map;

public interface ReactiveGrantTypeHandler extends Named {

    @SingleResult
    Publisher<HttpResponse<?>> handle(HttpRequest<?> request, Map<String, Object> body);
}
