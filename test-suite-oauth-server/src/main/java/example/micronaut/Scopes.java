package example.micronaut;

import java.util.Arrays;
import java.util.Collection;
import java.util.List;

/**
 * Scopes are saved the way OAuth 2.0 writes them: a space-delimited list.
 */
public final class Scopes {

    private Scopes() {
    }

    /**
     * @param scopes Scopes
     * @return The scopes as a space-delimited string
     */
    public static String join(Collection<String> scopes) {
        return String.join(" ", scopes);
    }

    /**
     * @param scopes A space-delimited string
     * @return The scopes
     */
    public static List<String> split(String scopes) {
        return scopes == null || scopes.isBlank() ? List.of() : Arrays.asList(scopes.trim().split("\\s+"));
    }
}
