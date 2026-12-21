plugins {
    id("java-library")
    id("io.micronaut.build.internal.security-tests")
}
dependencies {
    testAnnotationProcessor(mn.micronaut.inject.java)
    // Methods with constraints and @Valid controller bodies are only intercepted when the validation processor runs
    // with micronaut-validation on the compile classpath; micronaut-hibernate-validator brings it at runtime only.
    testAnnotationProcessor(mnValidation.micronaut.validation.processor)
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
