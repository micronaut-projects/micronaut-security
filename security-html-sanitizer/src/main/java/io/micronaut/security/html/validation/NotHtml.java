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

import io.micronaut.core.annotation.Experimental;
import jakarta.validation.Constraint;
import jakarta.validation.Payload;

import java.lang.annotation.Documented;
import java.lang.annotation.Repeatable;
import java.lang.annotation.Retention;
import java.lang.annotation.Target;

import static java.lang.annotation.ElementType.ANNOTATION_TYPE;
import static java.lang.annotation.ElementType.CONSTRUCTOR;
import static java.lang.annotation.ElementType.FIELD;
import static java.lang.annotation.ElementType.METHOD;
import static java.lang.annotation.ElementType.PARAMETER;
import static java.lang.annotation.ElementType.RECORD_COMPONENT;
import static java.lang.annotation.ElementType.TYPE_USE;
import static java.lang.annotation.RetentionPolicy.RUNTIME;

/**
 * The annotated {@link CharSequence} must be plain text: it must not contain HTML.
 *
 * <p>The constraint is a defense in depth against stored cross-site scripting (XSS): it stops markup such as
 * {@code <script>alert(1)</script>} from being stored in values that are rendered later. It does not replace
 * escaping on output.</p>
 *
 * <p>{@code null} and empty values are valid. Any other value is valid when sanitizing it with an OWASP policy that
 * allows no element, and decoding the result, gives back the value. Every {@code &} is treated as text, so values
 * such as {@code AT&T}, {@code Club&region} or the literal text {@code &lt;b&gt;} are valid, and so are
 * {@code O'Brien}, {@code a < b} and multi-line text with CRLF and tabs.</p>
 *
 * <p>Values with elements, end tags or comments, such as {@code <b>x</b>}, {@code <script>alert(1)</script>},
 * {@code </p>} or {@code <!-- x -->}, are invalid. Because the check compares the sanitizer output with the value,
 * a few values without markup are invalid as well:</p>
 * <ul>
 *     <li>a {@code <} directly followed by an ASCII letter, {@code !}, {@code ?} or {@code %}, such as {@code A<B},
 *     {@code Elo<Rating} or {@code a <% b}, which the sanitizer reads as the start of a tag or another markup
 *     construct;</li>
 *     <li>control characters {@code U+0000} to {@code U+001F} other than tab, LF and CR, unpaired surrogates,
 *     {@code U+FFFE} and {@code U+FFFF}, which the sanitizer removes;</li>
 *     <li>two consecutive opening braces, <code>&#123;&#123;</code>, or an opening brace at the end of the value,
 *     which the sanitizer breaks up so that template engines do not read them as an expression.</li>
 * </ul>
 *
 * <p>Conversely, a {@code <} that the sanitizer does not read as markup is valid, even where a browser would: a
 * {@code </} followed by a character other than an ASCII letter, such as {@code </ x>} or {@code </1>}, and a
 * {@code <}, {@code </}, {@code <!} or {@code <!-} at the end of the value.</p>
 *
 * <p>The validator uses its own policy, not the {@code HtmlSanitizer} bean or the policies configured with
 * {@code micronaut.security.html-sanitizer.policies}, and it keeps validating when the module or Micronaut Security
 * is disabled; the default message then resolves to its raw key unless the application sets {@code message} or
 * supplies the key with its own message source.</p>
 *
 * <p>This constraint does not replace contextual output escaping when the value is rendered. It is not a defense
 * against template injection: expressions such as <code>$&#123;7*7&#125;</code> or {@code #{7*7}} are valid. Valid
 * values are not safe to concatenate into HTML either, and values that are normalized or transformed after
 * validation must be validated again.</p>
 *
 * <p>This constraint is experimental in 5.6.0; its behavior may change in a later minor release. The rules above are
 * those of the OWASP Java HTML Sanitizer version managed by Micronaut Security; another version may accept or refuse
 * other values.</p>
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
@Experimental
@Documented
@Retention(RUNTIME)
@Target({METHOD, FIELD, ANNOTATION_TYPE, CONSTRUCTOR, PARAMETER, RECORD_COMPONENT, TYPE_USE})
@Constraint(validatedBy = NotHtmlValidator.class)
@Repeatable(NotHtml.List.class)
public @interface NotHtml {

    /**
     * The message of the violation. The default is a key of the module message bundle.
     *
     * @return The error message template.
     */
    String message() default "{io.micronaut.security.html.validation.NotHtml.message}";

    /**
     * The groups the constraint belongs to.
     *
     * @return The validation groups.
     */
    Class<?>[] groups() default {};

    /**
     * The payload associated with the constraint.
     *
     * @return The payload.
     */
    Class<? extends Payload>[] payload() default {};

    /**
     * Defines several {@link NotHtml} constraints on the same element.
     */
    @Documented
    @Retention(RUNTIME)
    @Target({METHOD, FIELD, ANNOTATION_TYPE, CONSTRUCTOR, PARAMETER, RECORD_COMPONENT, TYPE_USE})
    @interface List {

        /**
         * The constraints defined on the element.
         *
         * @return The {@link NotHtml} constraints.
         */
        NotHtml[] value();
    }
}
