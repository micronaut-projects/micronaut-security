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
        if (clientId == null || clientId.isEmpty()) {
            return clientId; // <1>
        }
        try {
            URI uri = new URI(clientId);
            if (("https".equalsIgnoreCase(uri.getScheme()) || "http".equalsIgnoreCase(uri.getScheme()))
                && uri.getHost() != null && uri.getRawUserInfo() == null && !uri.getRawAuthority().endsWith(":") // <2>
                && uri.getRawPath().isEmpty() && uri.getRawQuery() == null && uri.getRawFragment() == null) { // <3>
                return clientId + "/";
            }
        } catch (URISyntaxException _) {
            // the client metadata client rejects it
        }
        return clientId; // <4>
    }
}
//end::clazz[]
