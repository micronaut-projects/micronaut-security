package example.micronaut;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/**
 * Hashes of the secrets the authorization server issues: client secrets, authorization codes and refresh tokens.
 * They are 256-bit random values, not passwords a user chooses, so a SHA-256 digest is enough to keep them from being
 * recovered from the database.
 */
public final class Hashes {

    private Hashes() {
    }

    /**
     * @param value The value to hash
     * @return The SHA-256 digest of the value as a lowercase hexadecimal string
     */
    public static String sha256(String value) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * @param value The value presented, for example a client secret
     * @param hash The SHA-256 digest stored
     * @return Whether the digest of the value is the digest stored. The comparison takes the same time whether or not they match.
     */
    public static boolean matches(String value, String hash) {
        return MessageDigest.isEqual(sha256(value).getBytes(StandardCharsets.UTF_8), hash.getBytes(StandardCharsets.UTF_8));
    }
}
