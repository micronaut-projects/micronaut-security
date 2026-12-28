package io.micronaut.security.oauth2.client;

import io.micronaut.context.annotation.Requires;
import io.micronaut.data.jdbc.annotation.JdbcRepository;
import io.micronaut.data.model.query.builder.sql.Dialect;
import io.micronaut.data.repository.CrudRepository;

@Requires(property = "spec.name", value = "OauthApplicationRepositoryTest")
@JdbcRepository(dialect = Dialect.H2)
public interface OauthApplicationRepository extends CrudRepository<OauthApplicationEntity, String> {
}
