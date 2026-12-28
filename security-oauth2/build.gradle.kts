plugins {
    id("io.micronaut.build.internal.security-module")
}

dependencies {
    annotationProcessor(mn.micronaut.graal)
    annotationProcessor(mnSerde.micronaut.serde.processor)
    annotationProcessor(projects.micronautSecurityProcessor)
    annotationProcessor(mnValidation.micronaut.validation.processor)

    api(mnValidation.validation) //  // jakarta.validation:jakarta.validation-api
    testImplementation(mnValidation.micronaut.validation)
    compileOnly(mn.micronaut.inject.java)
    compileOnly(projects.micronautSecurityJwt)
    compileOnly(mn.micronaut.http.server)
    api(projects.micronautSecurity)
    compileOnly(mn.micronaut.http.client.core)
    compileOnly(mn.micronaut.http.netty)
    compileOnly(mn.jackson.databind)
    compileOnly(mnSession.micronaut.session)
    implementation(mnReactor.micronaut.reactor)

    testCompileOnly(projects.micronautSecurityProcessor)
    testAnnotationProcessor(mnData.micronaut.data.processor)
    testImplementation(mnData.micronaut.data.jdbc)
    testImplementation(mnSql.micronaut.jdbc.hikari)
    testRuntimeOnly(mnSql.h2)

    testImplementation(mnSerde.micronaut.serde.jackson)
    testImplementation(projects.micronautSecuritySession)
    testImplementation(mn.micronaut.http.client)
    testImplementation(mn.micronaut.http.server.netty)
    testImplementation(platform(mnTest.boms.testcontainers))
    testImplementation(libs.testcontainers)
    testImplementation(mn.groovy.json)
    testImplementation(projects.micronautSecurityJwt)
    testImplementation(projects.testSuiteUtils)
    testImplementation(projects.testSuiteUtilsSecurity)
    testImplementation(projects.testSuiteKeycloakDocker)
    testImplementation(libs.system.stubs.core)
    testImplementation(mn.micronaut.retry)
    testImplementation(libs.jsonassert)
    testImplementation(platform(mnTest.boms.junit))
    testImplementation(mnTest.mockito.core)
}
tasks.withType<Test> {
    useJUnitPlatform()
}
