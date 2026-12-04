package io.micronaut.security.handlers;

import io.micronaut.core.async.annotation.SingleResult;
import io.micronaut.core.naming.Named;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;

import java.util.Map;

public interface GrantTypeHandler extends Named {
    String GRANT_TYPE = "grant_type";

    HttpResponse<?> handle(HttpRequest<?> request, Map<String, Object> body);
}
