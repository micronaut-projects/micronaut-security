package io.micronaut.security.token.jwt.nimbus

import com.nimbusds.jose.JOSEException
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.jwk.JWK
import com.nimbusds.jose.jwk.KeyUse
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import io.micronaut.context.ApplicationContext
import io.micronaut.context.annotation.Replaces
import io.micronaut.context.annotation.Requires
import io.micronaut.core.type.Argument
import io.micronaut.core.util.CollectionUtils
import io.micronaut.core.util.StringUtils
import io.micronaut.http.HttpRequest
import io.micronaut.http.HttpResponse
import io.micronaut.http.annotation.Controller
import io.micronaut.http.annotation.Get
import io.micronaut.http.client.BlockingHttpClient
import io.micronaut.http.client.HttpClient
import io.micronaut.http.client.annotation.Client
import io.micronaut.runtime.server.EmbeddedServer
import io.micronaut.security.annotation.Secured
import io.micronaut.security.rules.SecurityRule
import io.micronaut.security.testutils.authprovider.MockAuthenticationProvider
import io.micronaut.security.testutils.authprovider.SuccessAuthenticationScenario
import io.micronaut.security.token.RolesFinder
import io.micronaut.security.token.jwt.endpoints.JwkProvider
import io.micronaut.security.token.jwt.signature.rsa.RSASignatureGeneratorConfiguration
import jakarta.inject.Inject
import jakarta.inject.Named
import jakarta.inject.Singleton
import org.slf4j.Logger
import org.slf4j.LoggerFactory
import reactor.core.publisher.Mono
import reactor.core.scheduler.Schedulers
import spock.lang.AutoCleanup
import spock.lang.Shared
import spock.lang.Specification

import java.security.Principal
import java.security.interfaces.RSAPrivateKey
import java.security.interfaces.RSAPublicKey

class BlockingRolesFinderJwksSpec extends Specification {

    static final String SPEC_NAME_PROPERTY = 'spec.name'

    @Shared
    Map gatewayConfig = [
            (SPEC_NAME_PROPERTY)              : 'BlockingRolesFinderJwksSpec.gateway',
            'micronaut.security.authentication': 'bearer',
    ]

    @AutoCleanup
    @Shared
    EmbeddedServer gatewayEmbeddedServer = ApplicationContext.run(EmbeddedServer, gatewayConfig)

    @AutoCleanup
    @Shared
    HttpClient gatewayClient = gatewayEmbeddedServer.applicationContext.createBean(HttpClient, gatewayEmbeddedServer.getURL())

    @Shared
    Map appConfig = [
            (SPEC_NAME_PROPERTY)                                                         : 'BlockingRolesFinderJwksSpec.app',
            'micronaut.security.authentication'                                          : 'bearer',
            'micronaut.security.token.jwt.nimbus.reactive-validator-execute-on-blocking': StringUtils.TRUE,
            'micronaut.security.token.jwt.signatures.jwks.gateway.url'                   : "http://localhost:${gatewayEmbeddedServer.port}/keys",
    ]

    @AutoCleanup
    @Shared
    EmbeddedServer appEmbeddedServer = ApplicationContext.run(EmbeddedServer, appConfig)

    @AutoCleanup
    @Shared
    HttpClient appClient = appEmbeddedServer.applicationContext.createBean(HttpClient, appEmbeddedServer.getURL())

    void "it is safe to use blocking RolesFinder when JWKS signature validation emits on the netty event loop"() {
        given:
        BlockingHttpClient authClient = gatewayClient.toBlocking()
        BlockingHttpClient client = appClient.toBlocking()

        when:
        HttpResponse<Map> response = authClient.exchange(loginRequest(), Map)

        then:
        noExceptionThrown()
        response.getBody().isPresent()
        response.getBody().get().containsKey("access_token")

        when:
        HttpRequest<?> request = HttpRequest.GET("/echo")
                .bearerAuth(response.body.get().get("access_token") as CharSequence)
        String json = client.retrieve(request)

        then:
        noExceptionThrown()
        '{"username":"john"}' == json
    }

    private static HttpRequest<?> loginRequest() {
        return HttpRequest.POST("/login",
                CollectionUtils.mapOf("username", "john", "password", "bogus"))
    }

    @Requires(property = SPEC_NAME_PROPERTY, value = 'BlockingRolesFinderJwksSpec.gateway')
    @Singleton
    static class CustomAuthenticationProvider extends MockAuthenticationProvider {
        CustomAuthenticationProvider() {
            super(Collections.singletonList(new SuccessAuthenticationScenario("john")))
        }
    }

    @Named("generator")
    @Singleton
    @Requires(property = SPEC_NAME_PROPERTY, value = 'BlockingRolesFinderJwksSpec.gateway')
    static class RSAJwkProvider implements JwkProvider, RSASignatureGeneratorConfiguration {
        private static final Logger LOG = LoggerFactory.getLogger(RSAJwkProvider.class)
        private RSAKey jwk

        RSAJwkProvider() {
            String keyId = UUID.randomUUID().toString()
            try {
                this.jwk = new RSAKeyGenerator(2048)
                        .algorithm(JWSAlgorithm.RS256)
                        .keyUse(KeyUse.SIGNATURE)
                        .keyID(keyId)
                        .generate()
            } catch (JOSEException e) {
                if (LOG.isErrorEnabled()) {
                    LOG.error("JOSEException generating RSA key", e)
                }
            }
        }

        @Override
        List<JWK> retrieveJsonWebKeys() {
            [jwk]
        }

        @Override
        RSAPrivateKey getPrivateKey() {
            try {
                return jwk.toRSAPrivateKey()
            } catch (JOSEException e) {
                if (LOG.isErrorEnabled()) {
                    LOG.error("JOSEException getting RSA private key", e)
                }
            }
            return null
        }

        @Override
        JWSAlgorithm getJwsAlgorithm() {
            if (jwk.getAlgorithm() instanceof JWSAlgorithm) {
                return (JWSAlgorithm) jwk.getAlgorithm()
            }
            return null
        }

        @Override
        RSAPublicKey getPublicKey() {
            try {
                return jwk.toRSAPublicKey()
            } catch (JOSEException e) {
                if (LOG.isErrorEnabled()) {
                    LOG.error("JOSEException getting RSA public key", e)
                }
            }
            return null
        }
    }

    @Requires(property = SPEC_NAME_PROPERTY, value = 'BlockingRolesFinderJwksSpec.app')
    @Controller("/echo")
    static class EchoController {
        @Secured("ROLE_ADMIN")
        @Get
        Map<String, String> index(Principal principal) {
            return Map.of("username", principal.name)
        }
    }

    @Requires(property = SPEC_NAME_PROPERTY, value = 'BlockingRolesFinderJwksSpec.app')
    @Controller("/roles")
    static class RolesController {
        @Secured(SecurityRule.IS_ANONYMOUS)
        @Get
        Map<String, List<String>> roles() {
            return Map.of("roles", Collections.singletonList("ROLE_ADMIN"))
        }
    }

    @Requires(property = SPEC_NAME_PROPERTY, value = 'BlockingRolesFinderJwksSpec.app')
    @Singleton
    @Replaces(RolesFinder.class)
    static class BlockingRolesFinder implements RolesFinder {
        @Inject
        @Client("/")
        HttpClient httpClient

        @Override
        List<String> resolveRoles(Map<String, Object> attributes) {
            if (Schedulers.isInNonBlockingThread()) {
                throw new IllegalStateException("BlockingRolesFinder must not run on a non-blocking thread: " + Thread.currentThread().name)
            }
            Map<String, List<String>> m = Mono.from(httpClient.retrieve(HttpRequest.GET("/roles"),
                    Argument.mapOf(Argument.of(String.class), Argument.listOf(String.class)))).block()
            return m.get("roles")
        }
    }
}
