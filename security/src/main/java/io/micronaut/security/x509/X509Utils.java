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
package io.micronaut.security.x509;

import static java.util.regex.Pattern.CASE_INSENSITIVE;

import io.micronaut.context.exceptions.ConfigurationException;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
import org.jspecify.annotations.NonNull;

/**
 * Package-private utility methods for X.509 authentication.
 *
 * @author Sergio del Amo
 * @since 5.6.0
 */
final class X509Utils {

    private X509Utils() {
    }

    /**
     * Compiles the subject DN regex, failing fast if it is invalid or does not contain exactly one capturing group.
     * The group is used to extract the name from the certificate subject DN, so a regex with zero or several
     * groups would never authenticate anybody.
     *
     * @param subjectDnRegex the subject DN regex
     * @return the compiled pattern
     * @throws ConfigurationException if the regex is not a valid regular expression with exactly one capturing group
     */
    @NonNull
    static Pattern compileSubjectDnRegex(@NonNull String subjectDnRegex) {
        Pattern pattern;
        try {
            pattern = Pattern.compile(subjectDnRegex, CASE_INSENSITIVE);
        } catch (PatternSyntaxException e) {
            throw new ConfigurationException(invalidSubjectDnRegexMessage(subjectDnRegex, syntaxErrorReason(e)), e);
        }
        int groupCount = pattern.matcher("").groupCount();
        if (groupCount != 1) {
            throw new ConfigurationException(invalidSubjectDnRegexMessage(subjectDnRegex, groupCountReason(groupCount)));
        }
        return pattern;
    }

    /**
     * Describes a syntax error on one line. {@link PatternSyntaxException#getMessage()} spans several lines and repeats the regex.
     *
     * @param e the syntax error
     * @return the description of the error, with its index when known
     */
    static String syntaxErrorReason(PatternSyntaxException e) {
        return e.getIndex() >= 0 ? e.getDescription() + " at index " + e.getIndex() : e.getDescription();
    }

    private static String groupCountReason(int groupCount) {
        String reason = "the regular expression must contain exactly one capturing group, which captures the principal name, but it contains ";
        if (groupCount == 0) {
            return reason + "none. Wrap the part that holds the name in parentheses, for example "
                + X509ConfigurationProperties.DEFAULT_SUBJECT_DN_REGEX;
        }
        return reason + groupCount + ". Turn the other groups into non-capturing groups with (?:...), for example (?:CN|UID)=(.*?)(?:,|$)";
    }

    private static String invalidSubjectDnRegexMessage(String subjectDnRegex, String reason) {
        return "Property [" + X509ConfigurationProperties.SUBJECT_DN_REGEX_PROPERTY + "] has an invalid value [" + subjectDnRegex + "]: " + reason;
    }
}
