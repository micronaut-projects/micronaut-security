package io.micronaut.security.oauth2.client.metadata;

import org.junit.jupiter.api.Test;
import org.slf4j.Logger;

import java.util.concurrent.TimeUnit;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

class RateLimitedWarningTest {

    @Test
    void logsAtMostOncePerMinute() {
        Logger logger = mock(Logger.class);
        RateLimitedWarning warning = new RateLimitedWarning(logger, "message");
        long now = System.nanoTime();
        warning.log(now);
        warning.log(now);
        warning.log(now + TimeUnit.MINUTES.toNanos(1) - 1);
        verify(logger, times(1)).warn("message");
        warning.log(now + TimeUnit.MINUTES.toNanos(1));
        verify(logger, times(2)).warn("message");
        warning.log(now + TimeUnit.MINUTES.toNanos(1) + 1);
        verify(logger, times(2)).warn("message");
    }
}
