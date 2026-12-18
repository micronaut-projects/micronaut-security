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
package io.micronaut.security.testutils;

import org.junit.jupiter.api.extension.AfterEachCallback;
import org.junit.jupiter.api.extension.BeforeEachCallback;
import org.junit.jupiter.api.extension.ExtensionContext;

import java.util.Locale;

/**
 * Runs each test with the Turkish default locale and restores the previous default, display and format locales
 * afterwards. In the Turkish locale {@code "I".toLowerCase()} is a dotless {@code ı}, so tests that use this extension
 * catch case conversions that depend on the default locale.
 *
 * <p>The locale is switched around each test method only. Start the {@code ApplicationContext} inside the test:
 * a context created in {@code @BeforeAll} or by {@code @MicronautTest} starts before the locale is switched.</p>
 *
 * <p>The default locale is JVM-wide, so annotate the test class with
 * {@code @ResourceLock(Resources.LOCALE)} as well, to keep it from running in parallel with other tests that use the
 * locale.</p>
 */
public final class TurkishLocaleExtension implements BeforeEachCallback, AfterEachCallback {

    private static final Locale TURKISH = Locale.forLanguageTag("tr-TR");
    private static final ExtensionContext.Namespace NAMESPACE = ExtensionContext.Namespace.create(TurkishLocaleExtension.class);
    private static final String PREVIOUS_LOCALES = "previousLocales";

    @Override
    public void beforeEach(ExtensionContext context) {
        context.getStore(NAMESPACE).put(PREVIOUS_LOCALES, new PreviousLocales(
            Locale.getDefault(),
            Locale.getDefault(Locale.Category.DISPLAY),
            Locale.getDefault(Locale.Category.FORMAT)));
        Locale.setDefault(TURKISH);
    }

    @Override
    public void afterEach(ExtensionContext context) {
        PreviousLocales previous = context.getStore(NAMESPACE).remove(PREVIOUS_LOCALES, PreviousLocales.class);
        Locale.setDefault(previous.locale());
        Locale.setDefault(Locale.Category.DISPLAY, previous.display());
        Locale.setDefault(Locale.Category.FORMAT, previous.format());
    }

    private record PreviousLocales(Locale locale, Locale display, Locale format) {
    }
}
