package example.micronaut;

import io.micronaut.context.MessageSource;
import io.micronaut.context.annotation.Factory;
import io.micronaut.context.i18n.ResourceBundleMessageSource;
import jakarta.inject.Singleton;

/**
 * The copy of the pages is in {@code src/main/resources/i18n/messages.properties}. The templates read it with
 * {@code #{...}} expressions, and the controllers with a {@link io.micronaut.context.LocalizedMessageSource}. Both
 * use the locale of the request, which comes from the {@code Accept-Language} header.
 */
@Factory
class MessageSourceFactory {

    @Singleton
    MessageSource createMessageSource() {
        return new ResourceBundleMessageSource("i18n.messages");
    }
}
