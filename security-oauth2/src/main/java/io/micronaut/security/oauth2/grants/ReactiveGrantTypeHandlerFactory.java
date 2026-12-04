package io.micronaut.security.oauth2.grants;

import io.micronaut.context.annotation.EachBean;
import io.micronaut.context.annotation.Factory;
import io.micronaut.core.annotation.Internal;
import io.micronaut.core.async.annotation.SingleResult;

@Factory
@Internal
final class ReactiveGrantTypeHandlerFactory {

    @SingleResult
    @EachBean(GrantTypeHandler.class)
    ReactiveGrantTypeHandler reactiveGrantTypeHandler(GrantTypeHandler grantTypeHandler) {
        return new ReactiveGrantTypeHandlerAdapter(grantTypeHandler);
    }
}
