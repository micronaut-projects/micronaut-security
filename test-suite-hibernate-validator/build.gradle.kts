plugins {
    id("java-library")
    id("io.micronaut.build.internal.security-tests")
}
dependencies {
    testAnnotationProcessor(mn.micronaut.inject.java)
    testAnnotationProcessor(mnValidation.micronaut.validation.processor)
    // Without micronaut-validation on the compile classpath, the validation processor does not intercept the @Valid controller body.
    testCompileOnly(mnValidation.micronaut.validation)
    testImplementation(mnTest.junit.jupiter.api)
    testImplementation(mnTest.micronaut.test.junit5)
    testRuntimeOnly(mnTest.junit.jupiter.engine)

    testRuntimeOnly(mnLogging.logback.classic)
    testImplementation(projects.micronautSecurity)
    testImplementation(projects.micronautSecurityHtmlSanitizer)
    testImplementation(mn.micronaut.http.client)
    testImplementation(mn.micronaut.http.server.netty)
    testImplementation(mn.micronaut.jackson.databind)
    testImplementation(mnHibernateValidator.micronaut.hibernate.validator)
    testImplementation(platform(mnTest.boms.junit))
    testImplementation(mnTest.junit.jupiter.params)
}
tasks.withType<Test> {
    useJUnitPlatform()
    // The tests assert the English messages
    systemProperty("user.language", "en")
}
