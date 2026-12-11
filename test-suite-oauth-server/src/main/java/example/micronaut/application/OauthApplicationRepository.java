package example.micronaut.application;

import io.micronaut.data.jdbc.annotation.JdbcRepository;
import io.micronaut.data.model.query.builder.sql.Dialect;
import io.micronaut.data.repository.CrudRepository;

import java.util.List;
import java.util.Optional;

@JdbcRepository(dialect = Dialect.H2)
public interface OauthApplicationRepository extends CrudRepository<OauthApplicationEntity, String> {

    List<OauthApplicationEntity> findByOwnerOrderByName(String owner);

    Optional<OauthApplicationEntity> findByClientIdAndOwner(String clientId, String owner);
}
