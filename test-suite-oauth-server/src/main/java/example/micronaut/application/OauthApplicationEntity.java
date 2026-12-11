package example.micronaut.application;

import io.micronaut.data.annotation.Id;
import io.micronaut.data.annotation.MappedEntity;
import io.micronaut.security.oauth2.client.OauthApplication;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.List;

/**
 * A registered {@link OauthApplication} with the client identifier it was issued, and, unless it is a public client,
 * the hash of its client secret.
 *
 * @param clientId The client identifier issued to the application
 * @param clientSecretHash SHA-256 digest of the client secret, {@code null} for a public client
 * @param owner The username of the user who registered the application
 * @param name The application name
 * @param iconUrl URL of an icon for the application
 * @param homepageUrl URL to the application's home page
 * @param description A short description of the application
 * @param privacyPolicyUrl A link to the application's privacy policy
 * @param redirectUrls The redirect URLs of the application, one per line
 */
@MappedEntity("oauth_application")
public record OauthApplicationEntity(
    @Id
    @NonNull String clientId,
    @Nullable String clientSecretHash,
    @NonNull String owner,
    @NonNull String name,
    @Nullable String iconUrl,
    @Nullable String homepageUrl,
    @Nullable String description,
    @Nullable String privacyPolicyUrl,
    @NonNull String redirectUrls
) {

    /**
     * @return Whether the application is a public client: one which cannot keep a client secret, such as a native or a single-page application.
     */
    public boolean publicClient() {
        return clientSecretHash == null;
    }

    /**
     * @return The redirect URLs of the application
     */
    public List<String> redirectUrlList() {
        return redirectUrls.lines().map(String::trim).filter(line -> !line.isEmpty()).toList();
    }

    /**
     * @return The application as the authorization server APIs of Micronaut Security see it
     */
    public OauthApplication toOauthApplication() {
        return new OauthApplication(name, iconUrl, homepageUrl, description, privacyPolicyUrl, redirectUrlList());
    }
}
