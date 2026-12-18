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
package io.micronaut.security.html.validation;

import io.micronaut.context.annotation.Requires;
import io.micronaut.context.i18n.ResourceBundleMessageSource;
import io.micronaut.core.annotation.Internal;
import io.micronaut.core.order.Ordered;
import io.micronaut.validation.validator.Validator;
import jakarta.inject.Singleton;

/**
 * Supplies the default message of {@link NotHtml} from the module bundle. It has the lowest precedence, so that an
 * application message source with the same key overrides it.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Singleton
@Internal
@Requires(classes = Validator.class)
final class NotHtmlMessages extends ResourceBundleMessageSource {

    private static final String BUNDLE_NAME = "io.micronaut.security.html.validation.NotHtmlMessages";

    NotHtmlMessages() {
        super(BUNDLE_NAME);
    }

    @Override
    public int getOrder() {
        return Ordered.LOWEST_PRECEDENCE;
    }
}
