package example.micronaut.authorization;

import example.micronaut.Scopes;
import io.micronaut.transaction.annotation.Transactional;
import jakarta.inject.Singleton;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * Remembers which scopes each user granted to each application.
 */
@Singleton
public class ConsentService {

    private final ConsentRepository repository;

    ConsentService(ConsentRepository repository) {
        this.repository = repository;
    }

    /**
     * @param username The user
     * @param clientId The client identifier of the application
     * @param scopes The scopes the application requests
     * @return Whether the user already granted the application every one of the scopes
     */
    public boolean isGranted(String username, String clientId, Collection<String> scopes) {
        return repository.findByUsernameAndClientId(username, clientId)
            .map(consent -> Scopes.split(consent.scopes()).containsAll(scopes))
            .orElse(false);
    }

    /**
     * Adds scopes to those the user granted to the application.
     *
     * @param username The user
     * @param clientId The client identifier of the application
     * @param scopes The scopes the user grants
     */
    @Transactional
    public void grant(String username, String clientId, Collection<String> scopes) {
        Optional<ConsentEntity> existing = repository.findByUsernameAndClientId(username, clientId);
        if (existing.isPresent()) {
            Set<String> granted = new LinkedHashSet<>(Scopes.split(existing.get().scopes()));
            granted.addAll(scopes);
            repository.update(new ConsentEntity(existing.get().id(), username, clientId, Scopes.join(granted)));
        } else {
            repository.save(new ConsentEntity(null, username, clientId, Scopes.join(scopes)));
        }
    }

    /**
     * @param username The user
     * @return What the user granted
     */
    public List<ConsentEntity> findByUsername(String username) {
        return repository.findByUsername(username);
    }

    /**
     * @param id The primary key of the consent
     * @param username The user
     * @return The consent removed, if it was a consent of the user
     */
    @Transactional
    public Optional<ConsentEntity> revoke(Long id, String username) {
        Optional<ConsentEntity> consent = repository.findByIdAndUsername(id, username);
        consent.ifPresent(repository::delete);
        return consent;
    }
}
