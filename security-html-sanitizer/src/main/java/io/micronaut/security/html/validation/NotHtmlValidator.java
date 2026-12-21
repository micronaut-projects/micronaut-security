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
     * Creates the validator. Jakarta Validation implementations instantiate it.
     */
    public NotHtmlValidator() {
        // Declared so that the public constructor has a Javadoc comment.
    }

    @Override
    public boolean isValid(@Nullable CharSequence value, ConstraintValidatorContext context) {
        if (StringUtils.isEmpty(value)) {
            return true;
        }
        String text = value.toString();
        return hasNoSanitizerSensitiveCharacter(text) || sanitizingKeepsText(text);
    }

    /**
     * Whether sanitizing and decoding the text gives back the text. The sanitizer output must not contain markup
     * either: with no element allowed, a {@code <} in the output is the comment that the sanitizer writes between two
     * opening braces, so a value that already contains that comment would otherwise compare equal.
     *
     * @param text The text
     * @return {@code true} if the sanitizer keeps the text
     */
    static boolean sanitizingKeepsText(String text) {
        String sanitized = NO_ELEMENTS.sanitize(text.replace("&", "&amp;"));
        return sanitized.indexOf('<') < 0 && text.equals(Encoding.decodeHtml(sanitized, false));
    }

    /**
     * Fast path with the same outcome as {@link #sanitizingKeepsText(String)}: the comparison can only fail for a
     * {@code <}, a <code>&#123;</code>, a control character U+0000 to U+001F other than tab, LF and CR, an unpaired
     * surrogate, U+FFFE or U+FFFF. Text without any of them is valid without sanitizing it.
     *
     * @param text The text
     * @return {@code true} if the text has none of the characters for which the sanitizer may change it
     */
    static boolean hasNoSanitizerSensitiveCharacter(String text) {
        int length = text.length();
        for (int i = 0; i < length; i++) {
            char c = text.charAt(i);
            if (c < ' ') {
                if (c != '\t' && c != '\n' && c != '\r') {
                    return false;
                }
            } else if (c == '<' || c == '{' || c == '\uFFFE' || c == '\uFFFF') {
                return false;
            } else if (Character.isHighSurrogate(c) && i + 1 < length && Character.isLowSurrogate(text.charAt(i + 1))) {
                i++;
            } else if (Character.isSurrogate(c)) {
                return false;
            }
        }
        return true;
    }
}
