package io.micronaut.security.oauth2.client.metadata;

import io.micronaut.security.oauth2.client.metadata.InvalidClientMetadataException.Reason;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.List;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;

class InvalidClientMetadataExceptionTest {

    @ParameterizedTest
    @EnumSource(Reason.class)
    void hasAReasonAndAMessageButNoCauseOrDocumentClientId(Reason reason) {
        InvalidClientMetadataException e = new InvalidClientMetadataException(reason, "message");
        assertSame(reason, e.getReason());
        assertEquals("message", e.getMessage());
        assertNull(e.getCause());
        assertNull(e.getDocumentClientId());
        assertNull(e.getStatus());
    }

    @Test
    void keepsTheDocumentClientIdAndTheCause() {
        IllegalStateException cause = new IllegalStateException("cause");
        InvalidClientMetadataException e = new InvalidClientMetadataException(Reason.CLIENT_ID_MISMATCH, "message",
            "https://example.org/other", cause);
        assertSame(Reason.CLIENT_ID_MISMATCH, e.getReason());
        assertEquals("message", e.getMessage());
        assertEquals("https://example.org/other", e.getDocumentClientId());
        assertSame(cause, e.getCause());
        assertNull(e.getStatus());
    }

    @Test
    void keepsTheStatus() {
        InvalidClientMetadataException e = new InvalidClientMetadataException(Reason.UNEXPECTED_STATUS, "message", null, null, 503);
        assertEquals(503, e.getStatus());
        assertSame(Reason.UNEXPECTED_STATUS, e.getReason());
        assertEquals("message", e.getMessage());
        assertNull(e.getDocumentClientId());
        assertNull(e.getCause());
        assertNull(new InvalidClientMetadataException(Reason.UNEXPECTED_STATUS, "message", null, null, null).getStatus());
    }

    @Test
    void acceptsNoDocumentClientIdAndNoCause() {
        InvalidClientMetadataException e = new InvalidClientMetadataException(Reason.UNREACHABLE, "message", null, null);
        assertNull(e.getDocumentClientId());
        assertNull(e.getCause());
    }

    @Test
    void isUnchecked() {
        assertInstanceOf(RuntimeException.class, new InvalidClientMetadataException(Reason.TOO_LARGE, "message"));
    }

    /**
     * Callers switch over the reasons, so a new one or a renamed one is a change of the contract.
     */
    @Test
    void hasTheDocumentedReasons() {
        assertEquals(List.of("INVALID_CLIENT_ID_URL", "REDIRECT", "UNREACHABLE", "UNEXPECTED_STATUS", "TOO_LARGE",
                "UNSUPPORTED_CONTENT_TYPE", "NO_DOCUMENT", "UNREADABLE_DOCUMENT", "MISSING_CLIENT_ID", "CLIENT_ID_MISMATCH", "SHARED_SECRET", "PRIVATE_KEY", "CONFLICTING_KEY_SOURCES",
                "INCONSISTENT_AUTH_METHODS", "NONE_SIGNING_ALG", "INCONSISTENT_SIGNING_ALGS"),
            Stream.of(Reason.values()).map(Enum::name).toList());
    }
}
