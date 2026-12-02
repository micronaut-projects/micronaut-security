package io.micronaut.security.docs.clientmetadata;

//tag::imports[]
import io.micronaut.security.oauth2.client.metadata.InvalidClientMetadataException;
//end::imports[]

//tag::clazz[]
final class TransientFailures {

    private TransientFailures() {
    }

    /**
     * Section 6.1 of the draft: a transient failure should not discard cached metadata.
     */
    static boolean isTransient(InvalidClientMetadataException e) {
        Integer status = e.getStatus(); // <1>
        return e.getReason() == InvalidClientMetadataException.Reason.UNREACHABLE
            || status != null && (status == 503 || status == 429);
    }
}
//end::clazz[]
