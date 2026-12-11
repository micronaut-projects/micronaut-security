package example.micronaut.application;

import io.micronaut.core.annotation.Introspected;
import io.micronaut.serde.annotation.Serdeable;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.jspecify.annotations.Nullable;

/**
 * The form a developer fills in to register or to edit an application. The message of a constraint is the key of its
 * copy in {@code i18n/messages.properties}.
 *
 * @param name The application name
 * @param homepageUrl URL to the application's home page
 * @param description A short description of the application
 * @param privacyPolicyUrl A link to the application's privacy policy
 * @param iconUrl URL of an icon for the application
 * @param redirectUrls The redirect URLs of the application, one per line
 * @param publicClient Whether the application is a public client. It is only read when the application is registered.
 */
@Serdeable
@Introspected
public record OauthApplicationForm(
    @NotBlank(message = "{applications.form.name.required}") @Size(max = 255, message = "{applications.form.name.tooLong}") String name,
    @Nullable @Size(max = 2048, message = "{applications.form.homepageUrl.tooLong}") String homepageUrl,
    @Nullable @Size(max = 2048, message = "{applications.form.description.tooLong}") String description,
    @Nullable @Size(max = 2048, message = "{applications.form.privacyPolicyUrl.tooLong}") String privacyPolicyUrl,
    @Nullable @Size(max = 2048, message = "{applications.form.iconUrl.tooLong}") String iconUrl,
    @NotBlank(message = "{applications.form.redirectUrls.required}") String redirectUrls,
    @Nullable Boolean publicClient
) {

    static OauthApplicationForm empty() {
        return new OauthApplicationForm("", null, null, null, null, "", false);
    }

    static OauthApplicationForm of(OauthApplicationEntity entity) {
        return new OauthApplicationForm(entity.name(), entity.homepageUrl(), entity.description(), entity.privacyPolicyUrl(),
            entity.iconUrl(), entity.redirectUrls(), entity.publicClient());
    }
}
