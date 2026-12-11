package example.micronaut.authorization;

import io.micronaut.data.jdbc.annotation.JdbcRepository;
import io.micronaut.data.model.query.builder.sql.Dialect;
import io.micronaut.data.repository.CrudRepository;

@JdbcRepository(dialect = Dialect.H2)
public interface AuthorizationCodeRepository extends CrudRepository<AuthorizationCodeEntity, String> {

    long deleteByCodeHash(String codeHash);
}
