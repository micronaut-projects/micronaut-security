package io.micronaut.security.oauth2.grants;

import io.micronaut.core.naming.Named;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.security.oauth2.client.ClientPassword;

import java.util.Map;

public interface GrantTypeHandler extends Named {
    String GRANT_TYPE = "grant_type";

    HttpResponse<?> handle(HttpRequest<?> request, Map<String, Object> body, ClientPassword clientPassword);
}
