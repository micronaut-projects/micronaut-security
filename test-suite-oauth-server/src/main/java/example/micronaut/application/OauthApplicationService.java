package example.micronaut.application;

import example.micronaut.Hashes;
import io.micronaut.security.oauth2.client.id.ClientIdGenerator;
import io.micronaut.security.oauth2.client.secret.ClientSecretGenerator;
import jakarta.inject.Singleton;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

/**
 * Registers applications, the OAuth 2.0 clients, and lets their owner manage them.
 */
@Singleton
public class OauthApplicationService {

    private static final Set<String> WEB_SCHEMES = Set.of("http", "https");
    private static final Set<String> FORBIDDEN_REDIRECT_SCHEMES = Set.of("javascript", "data", "vbscript", "file", "blob", "about");

    private final OauthApplicationRepository repository;
    private final ClientIdGenerator clientIdGenerator;
    private final ClientSecretGenerator clientSecretGenerator;

    OauthApplicationService(OauthApplicationRepository repository,
                            ClientIdGenerator clientIdGenerator,
                            ClientSecretGenerator clientSecretGenerator) {
        this.repository = repository;
        this.clientIdGenerator = clientIdGenerator;
        this.clientSecretGenerator = clientSecretGenerator;
    }

    /**
     * Registers an application. It is issued a client identifier and, unless it is a public client, a client secret.
     *
     * @param owner The username of the user who registers the application
     * @param form The information about the application
     * @return The application and its client secret
     */
    public RegisteredApplication register(String owner, OauthApplicationForm form) {
        boolean publicClient = Boolean.TRUE.equals(form.publicClient());
        String clientSecret = publicClient ? null : clientSecretGenerator.generate();
        OauthApplicationEntity entity = new OauthApplicationEntity(clientIdGenerator.generate(),
            clientSecret == null ? null : Hashes.sha256(clientSecret),
            owner,
            form.name().trim(),
            blankToNull(form.iconUrl()),
            blankToNull(form.homepageUrl()),
            blankToNull(form.description()),
            blankToNull(form.privacyPolicyUrl()),
            normalizeRedirectUrls(form.redirectUrls()));
        return new RegisteredApplication(repository.save(entity), clientSecret);
    }

    /**
     * @param owner The username of the owner
     * @return The applications the user registered
     */
    public List<OauthApplicationEntity> findByOwner(String owner) {
        return repository.findByOwnerOrderByName(owner);
    }

    /**
     * @param clientId The client identifier
     * @param owner The username of the owner
     * @return The application, if the user registered it
     */
    public Optional<OauthApplicationEntity> findByClientIdAndOwner(String clientId, String owner) {
        return repository.findByClientIdAndOwner(clientId, owner);
    }

    /**
     * Updates the information about an application. Its client identifier and its client secret do not change.
     *
     * @param clientId The client identifier
     * @param owner The username of the owner
     * @param form The information about the application
     * @return Whether the user registered the application and it was updated
     */
    public boolean update(String clientId, String owner, OauthApplicationForm form) {
        return repository.findByClientIdAndOwner(clientId, owner).map(existing -> {
            repository.update(new OauthApplicationEntity(existing.clientId(),
                existing.clientSecretHash(),
                existing.owner(),
                form.name().trim(),
                blankToNull(form.iconUrl()),
                blankToNull(form.homepageUrl()),
                blankToNull(form.description()),
                blankToNull(form.privacyPolicyUrl()),
                normalizeRedirectUrls(form.redirectUrls())));
            return true;
        }).orElse(false);
    }

    /**
     * @param clientId The client identifier
     * @param owner The username of the owner
     * @return Whether the user registered the application and it was deleted
     */
    public boolean delete(String clientId, String owner) {
        return repository.findByClientIdAndOwner(clientId, owner).map(existing -> {
            repository.delete(existing);
            return true;
        }).orElse(false);
    }

    /**
     * Checks the URLs of a form. The pages of this application render them as links and as the source of an image,
     * and send users to the redirect URLs, so a URL such as {@code javascript:alert(1)} must never be saved.
     *
     * @param form The information about the application
     * @return An error for each URL which cannot be accepted
     */
    public List<FormError> urlErrors(OauthApplicationForm form) {
        List<FormError> errors = new ArrayList<>();
        webUrlError("applications.form.homepageUrl.invalid", form.homepageUrl()).ifPresent(errors::add);
        webUrlError("applications.form.privacyPolicyUrl.invalid", form.privacyPolicyUrl()).ifPresent(errors::add);
        webUrlError("applications.form.iconUrl.invalid", form.iconUrl()).ifPresent(errors::add);
        if (form.redirectUrls() != null) {
            form.redirectUrls().lines().map(String::trim).filter(line -> !line.isEmpty())
                .forEach(redirectUrl -> redirectUrlError(redirectUrl).ifPresent(errors::add));
        }
        return errors;
    }

    private static Optional<FormError> webUrlError(String code, String url) {
        if (url == null || url.isBlank()) {
            return Optional.empty();
        }
        try {
            URI uri = new URI(url.trim());
            if (uri.getHost() != null && WEB_SCHEMES.contains(String.valueOf(uri.getScheme()).toLowerCase(Locale.ROOT))) {
                return Optional.empty();
            }
        } catch (URISyntaxException e) {
            // reported below
        }
        return Optional.of(FormError.of(code));
    }

    /**
     * RFC 6749 Section 3.1.2: a redirect URL is absolute and has no fragment. A native application can use a scheme
     * of its own, RFC 8252 Section 7.1, so other schemes are accepted, except those which run or load content in the
     * browser.
     */
    private static Optional<FormError> redirectUrlError(String redirectUrl) {
        try {
            URI uri = new URI(redirectUrl);
            if (!uri.isAbsolute() || uri.getFragment() != null) {
                return Optional.of(FormError.of("applications.form.redirectUrls.notAbsolute", redirectUrl));
            }
            String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
            if (FORBIDDEN_REDIRECT_SCHEMES.contains(scheme)) {
                return Optional.of(FormError.of("applications.form.redirectUrls.forbiddenScheme", scheme, redirectUrl));
            }
            if (WEB_SCHEMES.contains(scheme) && uri.getHost() == null) {
                return Optional.of(FormError.of("applications.form.redirectUrls.noHost", redirectUrl));
            }
            return Optional.empty();
        } catch (URISyntaxException e) {
            return Optional.of(FormError.of("applications.form.redirectUrls.invalid", redirectUrl));
        }
    }

    private static String normalizeRedirectUrls(String redirectUrls) {
        return String.join("\n", redirectUrls.lines().map(String::trim).filter(line -> !line.isEmpty()).toList());
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }
}
