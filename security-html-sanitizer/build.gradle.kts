plugins {
    id("io.micronaut.build.internal.security-module")
}

dependencies {
    api(mn.micronaut.http)
    api(projects.micronautSecurity)
    api(libs.managed.owasp.java.html.sanitizer)
    annotationProcessor(mnValidation.micronaut.validation.processor)
    testAnnotationProcessor(mnValidation.micronaut.validation.processor)
    testAnnotationProcessor(mnSerde.micronaut.serde.processor)
    testImplementation(mnValidation.micronaut.validation)
    testImplementation(mnSerde.micronaut.serde.jackson)
    testImplementation(mn.micronaut.http.server.netty)
    testImplementation(mn.micronaut.http.client)
}

tasks.withType<Test> {
    useJUnitPlatform()
    // The tests assert the English messages
    systemProperty("user.language", "en")
}
