package io.micronaut.security.x509;

import io.micronaut.context.exceptions.ConfigurationException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class X509ConfigurationPropertiesTest {

    @Test
    void subjectDnRegexDefaultsToTheCommonName() {
        assertEquals(X509ConfigurationProperties.DEFAULT_SUBJECT_DN_REGEX, new X509ConfigurationProperties().getSubjectDnRegex());
    }

    @Test
    void subjectDnRegexWithExactlyOneCapturingGroupIsSet() {
        X509ConfigurationProperties configuration = new X509ConfigurationProperties();

        configuration.setSubjectDnRegex("OU=(.*?)(?:,|$)");

        assertEquals("OU=(.*?)(?:,|$)", configuration.getSubjectDnRegex());
    }

    @ParameterizedTest
    @ValueSource(strings = {"CN=.*", "(CN)=(.*?)(?:,|$)", "CN=(.*?"})
    void invalidSubjectDnRegexIsRejectedAndThePreviousValueKept(String regex) {
        X509ConfigurationProperties configuration = new X509ConfigurationProperties();

        assertThrows(ConfigurationException.class, () -> configuration.setSubjectDnRegex(regex));
        assertEquals(X509ConfigurationProperties.DEFAULT_SUBJECT_DN_REGEX, configuration.getSubjectDnRegex());
    }
}
