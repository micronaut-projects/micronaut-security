package example.micronaut.application;

import java.util.List;

/**
 * Something wrong with a form. It names its copy instead of carrying it, so that the controller can show it in the
 * language of the user.
 *
 * @param code The key of the message in {@code i18n/messages.properties}
 * @param arguments The values of the {@code {0}}, {@code {1}}... placeholders of the message
 */
public record FormError(String code, List<String> arguments) {

    static FormError of(String code, String... arguments) {
        return new FormError(code, List.of(arguments));
    }
}
