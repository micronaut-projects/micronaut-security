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

import jakarta.validation.ConstraintValidatorContext;
import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.RepetitionInfo;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import java.lang.reflect.Proxy;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NotHtmlValidatorTest {

    private static final String ASCII_LETTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private static final String SAFE_CHARACTERS = ASCII_LETTERS + "0123456789 .,-'&;";

    private final NotHtmlValidator validator = new NotHtmlValidator();

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {
        " ",
        "\t\r\n",
        "O'Brien",
        "AT&T",
        "AT&amp;T",
        "Torre & Alfil",
        "a < b",
        "Sub-14 (<1800)",
        "x = y + z",
        "a@b.com",
        "&lt;b&gt;",
        "&#60;script&#62;",
        "Club&region",
        "&copy",
        "5 > 3",
        "a<=b",
        "1<2",
        "<3",
        "<>",
        "</>",
        "Torneo de Alcalá, Peón y Señor",
        "国际象棋",
        "شطرنج",
        "Family 👨‍👩‍👧 ♟️",
        "line1\r\nline2\ttab\nline3",
        "lone\rcarriage return",
        "non\u00a0breaking",
        "line\u2028separator",
        "next\u0085line",
        "del\u007f",
        "bom\ufeff",
        "single { brace }",
        "{ }",
        "x{y",
        "{ {x",
        "50 % off",
        "a < % b",
        "a<\u00c9",
        "a<\u00f1",
        "a<_",
        "a<1b",
        "a</ b"
    })
    void plainTextIsValid(String value) {
        assertTrue(validator.isValid(value, null), value);
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "<b>x</b>",
        "<script>alert(1)</script>",
        "<img src=x onerror=alert(1)>",
        "<a href=\"javascript:alert(1)\">x</a>",
        "</p>",
        "<!-- x -->",
        "<!DOCTYPE html>",
        "<?xml version=\"1.0\"?>",
        "<![CDATA[x]]>",
        "<b",
        "Hello <br> world"
    })
    void htmlIsInvalid(String value) {
        assertFalse(validator.isValid(value, null), value);
    }

    @ParameterizedTest
    @ValueSource(strings = {"A<B", "Elo<Rating", "a <! b", "a <? b", "a <% b"})
    void lessThanFollowedByALetterOrMarkupPunctuationIsInvalid(String value) {
        assertFalse(validator.isValid(value, null), value);
    }

    @ParameterizedTest
    @ValueSource(strings = {"\u0000", "a\u0007b", "a\u000bb", "a\u000cb", "a\u001bb", "a\ud800b", "a\udc00b", "a\ufffeb", "a\uffffb"})
    void controlCharactersUnpairedSurrogatesAndNonCharactersAreInvalid(String value) {
        assertFalse(validator.isValid(value, null), () -> value.codePoints().mapToObj(cp -> "U+%04X".formatted(cp)).toList().toString());
    }

    @Test
    void tabLineFeedAndCarriageReturnAreValid() {
        assertTrue(validator.isValid("a\tb\nc\rd", null));
    }

    @ParameterizedTest
    @ValueSource(strings = {"{{x}}", "Hello {{name}}", "{", "a {", "if (x) {", "{ {", "x{<!-- -->{y", "{<!-- -->{x}}", "{<!-- -->{constructor.constructor('alert(1)')()}}"})
    void doubleOpeningBracesOrATrailingOpeningBraceAreInvalid(String value) {
        assertFalse(validator.isValid(value, null), value);
    }

    @RepeatedTest(200)
    void textOfLettersDigitsAndPunctuationIsValid(RepetitionInfo repetition) {
        Random random = new Random(repetition.getCurrentRepetition());
        String value = randomText(random, SAFE_CHARACTERS, 1 + random.nextInt(40));

        assertTrue(validator.isValid(value, null), value);
    }

    @RepeatedTest(200)
    void lessThanFollowedByAnAsciiLetterAnywhereIsInvalid(RepetitionInfo repetition) {
        Random random = new Random(repetition.getCurrentRepetition());
        String letter = String.valueOf(ASCII_LETTERS.charAt(random.nextInt(ASCII_LETTERS.length())));
        String value = randomText(random, SAFE_CHARACTERS, random.nextInt(20)) + "<" + letter + randomText(random, SAFE_CHARACTERS, random.nextInt(20));

        assertFalse(validator.isValid(value, null), value);
    }

    @Test
    void largeValuesAreValidated() {
        String plain = "Torre & Alfil < 1800. ".repeat(50_000);
        String html = plain + "<b>x</b>";

        assertTrue(validator.isValid(plain, null));
        assertFalse(validator.isValid(html, null));
    }

    @Test
    void doesNotUseTheContext() {
        ConstraintValidatorContext context = (ConstraintValidatorContext) Proxy.newProxyInstance(
            getClass().getClassLoader(), new Class<?>[] {ConstraintValidatorContext.class}, (proxy, method, args) -> {
                throw new AssertionError("unexpected call to " + method.getName());
            });

        assertTrue(validator.isValid("Torre & Alfil", context));
        assertFalse(validator.isValid("<b>x</b>", context));
    }

    private static String randomText(Random random, String alphabet, int length) {
        StringBuilder builder = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            builder.append(alphabet.charAt(random.nextInt(alphabet.length())));
        }
        return builder.toString();
    }

    @Test
    void fastPathHasTheSameOutcomeAsSanitizingForEveryCodeUnit() {
        List<String> mismatches = new ArrayList<>();
        for (int c = 0; c <= Character.MAX_VALUE; c++) {
            String unit = String.valueOf((char) c);
            Map<String, String> positions = Map.of("alone", unit, "middle", "a" + unit + "b", "end", "a" + unit, "start", unit + "b");
            for (Map.Entry<String, String> position : positions.entrySet()) {
                String value = position.getValue();
                if (NotHtmlValidator.hasNoSanitizerSensitiveCharacter(value) && !NotHtmlValidator.sanitizingKeepsText(value)) {
                    mismatches.add("U+%04X %s accepted by the fast path but refused by the sanitizer".formatted(c, position.getKey()));
                }
            }
            if (!NotHtmlValidator.hasNoSanitizerSensitiveCharacter(unit) && validator.isValid("a" + unit + "b", null)
                && c != '<' && c != '{') {
                mismatches.add("U+%04X refused by the fast path but accepted by the sanitizer".formatted(c));
            }
        }
        assertEquals(List.of(), mismatches);
    }

    @ParameterizedTest
    @ValueSource(strings = {"\ud83d\ude00", "a\ud83d\ude00b", "\ud83f\udffe", "\udbff\udfff"})
    void surrogatePairsTakeTheFastPath(String value) {
        assertTrue(NotHtmlValidator.hasNoSanitizerSensitiveCharacter(value));
        assertTrue(NotHtmlValidator.sanitizingKeepsText(value));
    }

    @ParameterizedTest
    @ValueSource(strings = {"a\ud83d", "\ud83db", "\ude00\ud83d", "a\ude00"})
    void unpairedSurrogatesAreRefusedByBothPaths(String value) {
        assertFalse(NotHtmlValidator.hasNoSanitizerSensitiveCharacter(value));
        assertFalse(NotHtmlValidator.sanitizingKeepsText(value));
    }

    @RepeatedTest(200)
    void fastPathAgreesWithSanitizingOnRandomText(RepetitionInfo repetition) {
        Random random = new Random(repetition.getCurrentRepetition());
        String value = randomText(random, SAFE_CHARACTERS + "<>{}/!?%\t\r\n\u0007\u00e9\u4e2d\ud83d\ude00", 1 + random.nextInt(30));

        if (NotHtmlValidator.hasNoSanitizerSensitiveCharacter(value)) {
            assertTrue(NotHtmlValidator.sanitizingKeepsText(value), value);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"</ x>", "</1>", "<//x>", "a</ hidden text>b", "a<", "a</", "<!", "a<!-"})
    void lessThanNotReadAsMarkupByTheSanitizerIsValid(String value) {
        assertTrue(validator.isValid(value, null), value);
    }

    @ParameterizedTest
    @ValueSource(strings = {"${7*7}", "#{7*7}", "[[${7*7}]]", "{% if x %}"})
    void templateExpressionsOtherThanDoubleBracesAreValid(String value) {
        assertTrue(validator.isValid(value, null), value);
    }

    @Test
    void valuesValidSeparatelyCanFormATagTogether() {
        assertTrue(validator.isValid("<", null));
        assertTrue(validator.isValid("img src=x onerror=alert(1)>", null));
        assertFalse(validator.isValid("<" + "img src=x onerror=alert(1)>", null));
    }

    @Test
    void lookAlikesAreValidUntilNormalized() {
        String fullwidth = "\uff1cscript\uff1e";

        assertTrue(validator.isValid(fullwidth, null));
        assertFalse(validator.isValid(Normalizer.normalize(fullwidth, Normalizer.Form.NFKC), null));
    }

    @Test
    void validatesAnyCharSequence() {
        assertTrue(validator.isValid(new StringBuilder("Torre & Alfil"), null));
        assertFalse(validator.isValid(new StringBuilder("<b>x</b>"), null));
    }
}
