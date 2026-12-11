package example.micronaut.authorization;

import io.micronaut.data.jdbc.annotation.JdbcRepository;
import io.micronaut.data.model.query.builder.sql.Dialect;
import io.micronaut.data.repository.CrudRepository;

import java.util.List;
import java.util.Optional;

@JdbcRepository(dialect = Dialect.H2)
public interface ConsentRepository extends CrudRepository<ConsentEntity, Long> {

    Optional<ConsentEntity> findByUsernameAndClientId(String username, String clientId);

    List<ConsentEntity> findByUsername(String username);

    Optional<ConsentEntity> findByIdAndUsername(Long id, String username);
}
