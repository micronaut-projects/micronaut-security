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
package io.micronaut.security.csp.report;

import io.micronaut.context.BeanProvider;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.annotation.Internal;
import io.micronaut.core.convert.ArgumentConversionContext;
import io.micronaut.core.convert.ConversionContext;
import io.micronaut.core.type.Argument;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.bind.binders.NonBlockingBodyArgumentBinder;
import io.micronaut.http.server.binding.RequestArgumentSatisfier;
import io.micronaut.security.csp.report.ContentSecurityPolicyController.ReportStream;
import jakarta.inject.Singleton;

import java.io.InputStream;
import java.util.Optional;

/**
 * Uses the server's streaming body binder for the CSP controller so that Netty does not buffer a
 * whole batch before the controller can enforce its limit. Servlet servers bind bodies through
 * {@link ContentSecurityPolicyReportStreamReader} instead.
 */
@Internal
@Requires(beans = ContentSecurityPolicyController.class)
@Singleton
final class ContentSecurityPolicyReportStreamBinder implements NonBlockingBodyArgumentBinder<ReportStream> {
    private static final Argument<ReportStream> TYPE = Argument.of(ReportStream.class);
    private final BeanProvider<RequestArgumentSatisfier> satisfier;

    /**
     * @param satisfier resolves the active server's registry lazily because it contains this binder
     */
    ContentSecurityPolicyReportStreamBinder(BeanProvider<RequestArgumentSatisfier> satisfier) {
        this.satisfier = satisfier;
    }

    @Override
    public Argument<ReportStream> argumentType() {
        return TYPE;
    }

    @Override
    public BindingResult<ReportStream> bind(ArgumentConversionContext<ReportStream> context, HttpRequest<?> source) {
        Argument<InputStream> stream = Argument.of(InputStream.class, context.getArgument().getName(), context.getAnnotationMetadata());
        return satisfier.get().getBinderRegistry().findArgumentBinder(stream).orElseThrow()
            .bind(ConversionContext.of(stream), source)
            .flatMap(input -> () -> Optional.of(new ReportStream(input)));
    }
}
