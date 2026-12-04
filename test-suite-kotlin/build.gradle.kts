plugins {
    id("io.micronaut.build.internal.kotlin-kapt")
    id("io.micronaut.build.internal.security-tests")
}

dependencies {
    testImplementation(platform(kotlin("bom")))
    testImplementation(kotlin("stdlib"))
    testImplementation(mn.kotlinx.coroutines.core)
    kaptTest(mn.micronaut.inject.java)
    kaptTest(projects.micronautSecurityProcessor)

    testImplementation(mnTest.junit.jupiter.api)
    testImplementation(mnTest.micronaut.test.junit5)
    testRuntimeOnly(mnTest.junit.jupiter.engine)

    testRuntimeOnly(mnLogging.logback.classic)
    testImplementation(mn.micronaut.management)
    testImplementation(mn.micronaut.http.server.netty)
    testImplementation(mn.micronaut.http.client)
    testImplementation(projects.micronautSecurityFetchMetadata)
    testImplementation(projects.micronautSecurityJwt)
    testImplementation(projects.micronautSecurityOauth2)
    testImplementation(projects.micronautSecurityCsp)
    testImplementation(mnViews.micronaut.views.thymeleaf)
    testImplementation(projects.micronautSecurityPasswordArgon2Bouncycastle)
    testImplementation(projects.testSuiteKeycloakDocker)
    testImplementation(projects.testSuiteUtils)
    testImplementation(projects.testSuiteUtilsSecurity)
    testImplementation(mnReactor.micronaut.reactor)
    testImplementation(platform(mnTest.boms.testcontainers))
    testImplementation(libs.testcontainers)
    testImplementation(libs.testcontainers.junit.jupiter)

    testImplementation(mn.jackson.databind)
    kaptTest(mnSerde.micronaut.serde.processor)
    testImplementation(mnSerde.micronaut.serde.jackson)

    kaptTest(mnData.micronaut.data.processor)
    testImplementation(mnData.micronaut.data.jdbc)
    testImplementation(mnSql.h2)
    testImplementation(mnSql.micronaut.jdbc.hikari)
    testImplementation(libs.awaitility)
    testImplementation(libs.bcpkix)
}
tasks.withType<Test> {
    useJUnitPlatform()
}
