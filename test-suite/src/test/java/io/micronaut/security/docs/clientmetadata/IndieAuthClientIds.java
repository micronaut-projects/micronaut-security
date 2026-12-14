package io.micronaut.security.docs.clientmetadata;

//tag::imports[]
import java.net.URI;
import java.net.URISyntaxException;
//end::imports[]

//tag::clazz[]
final class IndieAuthClientIds {

    private IndieAuthClientIds() {
    }

    /**
     * Section 3.4 of IndieAuth: a client identifier with no path is treated as if it had the path /.
     */
    static String normalize(String clientId) {
        try {
            URI uri = new URI(clientId);
            if (uri.getRawPath() != null && uri.getRawPath().isEmpty() // <1>
                && uri.getRawQuery() == null && uri.getRawFragment() == null) { // <2>
                return clientId + "/";
            }
        } catch (URISyntaxException _) {
            // the client metadata client rejects it
        }
        return clientId; // <3>
    }
}
//end::clazz[]
