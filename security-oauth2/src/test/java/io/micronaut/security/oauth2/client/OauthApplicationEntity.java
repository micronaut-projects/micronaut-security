package io.micronaut.security.oauth2.client;

import io.micronaut.data.annotation.Id;
import io.micronaut.data.annotation.MappedEntity;
import io.micronaut.data.annotation.TypeDef;
import io.micronaut.data.model.DataType;
import org.jspecify.annotations.NonNull;
import org.jspecify.annotations.Nullable;

import java.util.List;

/**
 * Example of how a registered {@link OauthApplication} could be persisted. Once registered, the application is
 * issued a client identifier and a client secret. Only a hash of the client secret is stored.
 *
 * @param clientId The client identifier issued to the application
 * @param clientSecretHash Hash of the client secret issued to the application
 * @param name The application name
 * @param iconUrl URL of an icon for the application
 * @param homepageUrl URL to the application's home page
 * @param description A short description of the application
 * @param privacyPolicyUrl A link to the application's privacy policy
 * @param redirectUrls The redirect URLs of the application
 */
@MappedEntity("oauth_application")
public record OauthApplicationEntity(
    @Id
    @NonNull
    String clientId,

    @NonNull
    String clientSecretHash,

    @NonNull
    String name,

    @Nullable
    String iconUrl,

    @Nullable
    String homepageUrl,

    @Nullable
    String description,

    @Nullable
    String privacyPolicyUrl,

    @TypeDef(type = DataType.STRING_ARRAY)
    @NonNull
    List<String> redirectUrls
) {

    @NonNull
    static OauthApplicationEntity of(@NonNull String clientId, @NonNull String clientSecretHash, @NonNull OauthApplication application) {
        return new OauthApplicationEntity(clientId,
            clientSecretHash,
            application.name(),
            application.iconUrl(),
            application.homepageUrl(),
            application.description(),
            application.privacyPolicyUrl(),
            application.redirectUrls());
    }

    @NonNull
    OauthApplication toOauthApplication() {
        return new OauthApplication(name, iconUrl, homepageUrl, description, privacyPolicyUrl, redirectUrls);
    }
}
