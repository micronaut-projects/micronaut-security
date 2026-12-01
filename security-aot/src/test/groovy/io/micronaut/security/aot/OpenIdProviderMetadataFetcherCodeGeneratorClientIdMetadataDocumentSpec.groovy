//file:noinspection HardCodedStringLiteral
package io.micronaut.security.aot

import io.micronaut.aot.core.AOTCodeGenerator
import io.micronaut.aot.core.codegen.AbstractSourceGeneratorSpec
import io.micronaut.context.ApplicationContext
import io.micronaut.context.ApplicationContextBuilder
import io.micronaut.context.annotation.Requires
import io.micronaut.context.env.Environment
import io.micronaut.http.annotation.Controller
import io.micronaut.http.annotation.Get
import io.micronaut.runtime.server.EmbeddedServer
import io.micronaut.security.annotation.Secured
import io.micronaut.security.rules.SecurityRule
import jakarta.inject.Singleton
import spock.lang.AutoCleanup
import spock.lang.Shared

/**
 * Spock is used because micronaut-aot's {@link AbstractSourceGeneratorSpec} harness is Spock-only.
 * The absent case is covered by {@link OpenIdProviderMetadataFetcherCodeGeneratorSpec}: its fixture omits the key
 * and its expected source, matched exactly, contains no {@code clientIdMetadataDocumentSupported} call.
 */
class OpenIdProviderMetadataFetcherCodeGeneratorClientIdMetadataDocumentSpec extends AbstractSourceGeneratorSpec {

    @AutoCleanup
    @Shared
    EmbeddedServer embeddedServer = ApplicationContext.run(EmbeddedServer,
            ['spec.name': 'OpenIdProviderMetadataFetcherCodeGeneratorClientIdMetadataDocumentSpec'],
            Environment.TEST)

    @Override
    protected void customizeContext(ApplicationContextBuilder builder) {
        builder = builder.properties([
                'micronaut.security.oauth2.clients.cimd.client-id': 'XXX',
                'micronaut.security.oauth2.clients.cimd.client-secret': 'YYY',
                'micronaut.security.oauth2.clients.cimd.openid.issuer': "http://localhost:$embeddedServer.port",
        ])
        builder.environments(Environment.TEST)
        super.customizeContext(builder)
    }

    @Override
    AOTCodeGenerator newGenerator() {
        return new OpenIdProviderMetadataFetcherCodeGenerator()
    }

    void "generated metadata keeps client_id_metadata_document_supported #supported"(boolean supported) {
        given: 'the stub authorization server publishes the value; the AOT context only fetches it in generate()'
        embeddedServer.applicationContext.getBean(ClientIdMetadataDocumentSupportedValue).supported = supported

        when:
        generate()

        then:
        assertThatGeneratedSources {
            doesNotCreateInitializer()
            hasClass("AotOpenIdProviderMetadataFetcherCode") {
                withSources """package io.micronaut.test;

import io.micronaut.core.optim.StaticOptimizations;
import io.micronaut.security.oauth2.client.DefaultOpenIdProviderMetadata;
import io.micronaut.security.oauth2.client.DefaultOpenIdProviderMetadataFetcher;
import java.lang.Override;
import java.lang.String;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Supplier;

public class AotOpenIdProviderMetadataFetcherCode implements StaticOptimizations.Loader<DefaultOpenIdProviderMetadataFetcher.Optimizations> {
  @Override
  public DefaultOpenIdProviderMetadataFetcher.Optimizations load() {
    Map<String, Supplier<DefaultOpenIdProviderMetadata>> configs = new HashMap<String, Supplier<DefaultOpenIdProviderMetadata>>();
    configs.put("cimd", AotOpenIdProviderMetadataFetcherCimd::create);
    return new DefaultOpenIdProviderMetadataFetcher.Optimizations(configs);
  }
}"""
            }
            hasClass("AotOpenIdProviderMetadataFetcherCimd") {
                withSources """package io.micronaut.test;

import io.micronaut.security.oauth2.client.DefaultOpenIdProviderMetadata;
import java.lang.String;
import java.util.ArrayList;
import java.util.List;

public class AotOpenIdProviderMetadataFetcherCimd {
  public static DefaultOpenIdProviderMetadata create() {
    DefaultOpenIdProviderMetadata.Builder builder = DefaultOpenIdProviderMetadata.builder("cimd");
    builder.authorizationEndpoint("https://auth.example.com/authorize");
    List<String> idTokenSigningAlgValuesSupported = new ArrayList<>();
    idTokenSigningAlgValuesSupported.add("RS256");
    builder.idTokenSigningAlgValuesSupported(idTokenSigningAlgValuesSupported);
    builder.issuer("https://auth.example.com");
    builder.jwksUri("https://auth.example.com/keys");
    List<String> responseTypesSupported = new ArrayList<>();
    responseTypesSupported.add("code");
    builder.responseTypesSupported(responseTypesSupported);
    List<String> subjectTypesSupported = new ArrayList<>();
    subjectTypesSupported.add("public");
    builder.subjectTypesSupported(subjectTypesSupported);
    builder.tokenEndpoint("https://auth.example.com/token");
    builder.claimsParameterSupported(false);
    builder.clientIdMetadataDocumentSupported(${supported});
    return builder.build();
  }
}"""
                compiles()
            }
        }

        where:
        supported << [true, false]
    }

    @Requires(property = 'spec.name', value = 'OpenIdProviderMetadataFetcherCodeGeneratorClientIdMetadataDocumentSpec')
    @Singleton
    static class ClientIdMetadataDocumentSupportedValue {
        boolean supported
    }

    @Requires(property = 'spec.name', value = 'OpenIdProviderMetadataFetcherCodeGeneratorClientIdMetadataDocumentSpec')
    @Controller
    static class ClientIdMetadataDocumentOpenIdConfigurationController {

        private final ClientIdMetadataDocumentSupportedValue value

        ClientIdMetadataDocumentOpenIdConfigurationController(ClientIdMetadataDocumentSupportedValue value) {
            this.value = value
        }

        @Get("/.well-known/openid-configuration")
        @Secured(SecurityRule.IS_ANONYMOUS)
        String index() {
            '{"authorization_endpoint":"https://auth.example.com/authorize","id_token_signing_alg_values_supported":["RS256"],"issuer":"https://auth.example.com","jwks_uri":"https://auth.example.com/keys","response_types_supported":["code"],"subject_types_supported":["public"],"token_endpoint":"https://auth.example.com/token","client_id_metadata_document_supported":' + value.supported + '}'
        }
    }
}
