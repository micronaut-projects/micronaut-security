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
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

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

    @ParameterizedTest
    @CsvSource({
        "es, no debe contener HTML",
        "de, darf kein HTML enthalten",
        "de-AT, darf kein HTML enthalten",
        "fr, ne doit pas contenir de HTML",
        "fr-CA, ne doit pas contenir de HTML",
        "it, non deve contenere HTML",
        "pt, não deve conter HTML",
        "pt-BR, não deve conter HTML",
        "zh, 不能包含 HTML",
        "zh-CN, 不能包含 HTML"
    })
    void resolvesTheTranslations(String languageTag, String expected) {
        NotHtmlMessages messages = new NotHtmlMessages();

        assertEquals(expected, messages.getMessage(KEY, Locale.forLanguageTag(languageTag)).orElseThrow());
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
