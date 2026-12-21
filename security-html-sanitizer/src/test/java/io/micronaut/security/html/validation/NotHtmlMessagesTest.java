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

import io.micronaut.context.ApplicationContext;
import org.junit.jupiter.api.Test;

import java.util.Locale;
import java.util.Map;
import java.util.ResourceBundle;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

class NotHtmlMessagesTest {

    private static final String KEY = "io.micronaut.security.html.validation.NotHtml.message";

    @Test
    void resolvesTheMessageKeyWithTheLowestPrecedence() {
        try (ApplicationContext context = ApplicationContext.run()) {
            NotHtmlMessages messages = context.getBean(NotHtmlMessages.class);

            assertEquals("must not contain HTML", messages.getMessage(KEY, Locale.ENGLISH).orElseThrow());
            assertEquals("no debe contener HTML", messages.getMessage(KEY, Locale.forLanguageTag("es")).orElseThrow());
            assertEquals("no debe contener HTML", messages.getMessage(KEY, Locale.forLanguageTag("es-ES")).orElseThrow());
            assertEquals(Integer.MAX_VALUE, messages.getOrder());
        }
    }

    @Test
    void englishDoesNotFallBackToASpanishDefaultLocale() {
        Locale defaultLocale = Locale.getDefault();
        Locale.setDefault(Locale.forLanguageTag("es-ES"));
        try {
            ResourceBundle.clearCache();
            NotHtmlMessages messages = new NotHtmlMessages();

            assertEquals("must not contain HTML", messages.getMessage(KEY, Locale.ENGLISH).orElseThrow());
            assertEquals("must not contain HTML", messages.getMessage(KEY, Locale.US).orElseThrow());
        } finally {
            Locale.setDefault(defaultLocale);
            ResourceBundle.clearCache();
        }
    }

    @Test
    void isNotABeanWhenTheModuleIsDisabled() {
        try (ApplicationContext context = ApplicationContext.run(Map.of("micronaut.security.html-sanitizer.enabled", false))) {
            assertFalse(context.containsBean(NotHtmlMessages.class));
        }
    }
}
