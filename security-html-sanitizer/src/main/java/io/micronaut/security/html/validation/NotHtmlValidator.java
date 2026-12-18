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

import io.micronaut.core.annotation.Internal;
import io.micronaut.core.annotation.Introspected;
import io.micronaut.core.util.StringUtils;
import jakarta.validation.ConstraintValidator;
import jakarta.validation.ConstraintValidatorContext;
import org.jspecify.annotations.Nullable;
import org.owasp.html.Encoding;
import org.owasp.html.HtmlPolicyBuilder;
import org.owasp.html.PolicyFactory;

/**
 * Validates {@link NotHtml}. A value is valid when sanitizing it with a policy that allows no element, and decoding
 * the result, gives back the value. Every {@code &} is escaped before sanitizing, so that the sanitizer does not
 * decode entities in the value. The validator is {@link Introspected} rather than a bean, so that it keeps
 * validating when Micronaut Security or the HTML sanitizer module is disabled.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Internal
@Introspected
public final class NotHtmlValidator implements ConstraintValidator<NotHtml, CharSequence> {

    private static final PolicyFactory NO_ELEMENTS = new HtmlPolicyBuilder().toFactory();

    /**
     * Creates the validator. Validation implementations instantiate it through its introspection.
     */
    public NotHtmlValidator() {
    }

    @Override
    public boolean isValid(@Nullable CharSequence value, ConstraintValidatorContext context) {
        if (StringUtils.isEmpty(value)) {
            return true;
        }
        String text = value.toString();
        return text.equals(Encoding.decodeHtml(NO_ELEMENTS.sanitize(text.replace("&", "&amp;")), false));
    }
}
