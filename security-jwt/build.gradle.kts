import org.gradle.api.tasks.testing.logging.TestExceptionFormat

plugins {
    id("io.micronaut.build.internal.security-module")
}

dependencies {
    annotationProcessor(mn.micronaut.graal)
    annotationProcessor(mnSerde.micronaut.serde.processor)
    annotationProcessor(mnValidation.micronaut.validation.processor)
    api(mnValidation.validation) //  // jakarta.validation:jakarta.validation-api
    testImplementation(mnValidation.micronaut.validation)
    api(projects.micronautSecurity)
    api(libs.managed.nimbus.jose.jwt)
    implementation(mnReactor.micronaut.reactor)
    implementation(mn.micronaut.retry)
    compileOnly(mnCache.micronaut.cache.core)
    testImplementation(libs.bcpkix)
    testImplementation(mnCache.micronaut.cache.caffeine)

    compileOnly(mn.micronaut.http.client.core)
    compileOnly(mn.micronaut.http.server)
    compileOnly(mn.micronaut.json.core)

    testImplementation(mn.micronaut.management)
    testImplementation(mn.micronaut.http.client)
    testImplementation(mnSerde.micronaut.serde.jackson)
    testImplementation(mn.micronaut.http.server.netty)
    testImplementation(projects.testSuiteUtils)
    testImplementation(projects.testSuiteUtilsSecurity)
    testImplementation(mnMultitenancy.micronaut.multitenancy)
    testImplementation(mnViews.micronaut.views.velocity)
    testRuntimeOnly(mnViews.velocity.engine.core)

    testImplementation(mn.snakeyaml)
    testImplementation(mn.micronaut.websocket)
    testImplementation(mn.groovy.json)
    testImplementation(platform(mnTest.boms.testcontainers))
    testImplementation(libs.testcontainers)

    testImplementation(libs.system.stubs.core)

}

tasks.test {
    testLogging.showStandardStreams = true
    testLogging.exceptionFormat = TestExceptionFormat.FULL
}
