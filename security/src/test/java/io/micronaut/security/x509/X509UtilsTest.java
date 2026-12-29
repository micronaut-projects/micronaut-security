package io.micronaut.security.x509;

import io.micronaut.context.exceptions.ConfigurationException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class X509UtilsTest {

    @Test
    void subjectDnRegexPropertyIsTheDocumentedPropertyName() {
        assertEquals("micronaut.security.x509.subject-dn-regex", X509ConfigurationProperties.SUBJECT_DN_REGEX_PROPERTY);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            X509ConfigurationProperties.DEFAULT_SUBJECT_DN_REGEX,
            "OU=(.*?)(?:,|$)",
            "CN=([^,]+)(?:,|$)",
            "CN=(?<name>[^,]+)",
            "(?i)CN=([^,]+)(?=,|$)",
            "CN\\(=(.*?)(?:,|$)",
            "CN=([^(,]+)"
    })
    void regexWithExactlyOneCapturingGroupIsCompiled(String regex) {
        Pattern pattern = X509Utils.compileSubjectDnRegex(regex);

        assertNotNull(pattern);
        assertEquals(regex, pattern.pattern());
        assertEquals(1, pattern.matcher("").groupCount());
    }

    @Test
    void compiledPatternIsCaseInsensitive() {
        Pattern pattern = X509Utils.compileSubjectDnRegex(X509ConfigurationProperties.DEFAULT_SUBJECT_DN_REGEX);

        Matcher matcher = pattern.matcher("cn=alice,OU=Engineering,O=Example");

        assertTrue(matcher.find());
        assertEquals("alice", matcher.group(1));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "CN=.*?(?:,|$)",
            "",
            "[(]CN=.*",
            "CN\\(.*\\)"
    })
    void regexWithoutCapturingGroupIsRejectedWithAHintToAddOne(String regex) {
        ConfigurationException e = assertThrows(ConfigurationException.class, () -> X509Utils.compileSubjectDnRegex(regex));

        assertEquals("Property [micronaut.security.x509.subject-dn-regex] has an invalid value [" + regex + "]: "
                + "the regular expression must contain exactly one capturing group, which captures the principal name, but it contains none. "
                + "Wrap the part that holds the name in parentheses, for example CN=(.*?)(?:,|$)", e.getMessage());
    }

    @ParameterizedTest
    @CsvSource(delimiter = ';', value = {
            "(CN)=(.*?)(?:,|$);2",
            "(CN|UID)=((.*?))(?:,|$);3"
    })
    void regexWithSeveralCapturingGroupsIsRejectedWithAHintToUseNonCapturingGroups(String regex, int groupCount) {
        ConfigurationException e = assertThrows(ConfigurationException.class, () -> X509Utils.compileSubjectDnRegex(regex));

        assertEquals("Property [micronaut.security.x509.subject-dn-regex] has an invalid value [" + regex + "]: "
                + "the regular expression must contain exactly one capturing group, which captures the principal name, but it contains " + groupCount + ". "
                + "Turn the other groups into non-capturing groups with (?:...), for example (?:CN|UID)=(.*?)(?:,|$)", e.getMessage());
    }

    @Test
    void invalidRegexIsRejected() {
        String regex = "CN=(.*?";

        ConfigurationException e = assertThrows(ConfigurationException.class, () -> X509Utils.compileSubjectDnRegex(regex));

        assertInstanceOf(PatternSyntaxException.class, e.getCause());
        assertEquals("Property [micronaut.security.x509.subject-dn-regex] has an invalid value [CN=(.*?]: Unclosed group at index 7", e.getMessage());
    }

    @Test
    void syntaxErrorWithoutIndexIsDescribedWithoutIndex() {
        assertEquals("Unknown error", X509Utils.syntaxErrorReason(new PatternSyntaxException("Unknown error", "CN=(.*?)", -1)));
    }
}
