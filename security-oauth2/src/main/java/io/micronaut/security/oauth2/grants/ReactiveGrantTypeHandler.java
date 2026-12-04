package io.micronaut.security.oauth2.grants;

import io.micronaut.core.async.annotation.SingleResult;
import io.micronaut.core.naming.Named;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import org.reactivestreams.Publisher;
import io.micronaut.security.oauth2.client.ClientPassword;
import java.util.Map;

public interface ReactiveGrantTypeHandler extends Named {

    @SingleResult
    Publisher<HttpResponse<?>> handle(HttpRequest<?> request, Map<String, Object> body, ClientPassword clientPassword);
}
