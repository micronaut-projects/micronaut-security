plugins {
    id("io.micronaut.build.internal.security-module")
}

dependencies {
    api(mn.micronaut.http)
    api(projects.micronautSecurity)
    api(libs.managed.owasp.java.html.sanitizer)
    compileOnly(mnValidation.micronaut.validation)
    testAnnotationProcessor(mnValidation.micronaut.validation.processor)
    testAnnotationProcessor(mnSerde.micronaut.serde.processor)
    testImplementation(mnValidation.micronaut.validation)
    testImplementation(mnSerde.micronaut.serde.jackson)
    testImplementation(mn.micronaut.http.server.netty)
    testImplementation(mn.micronaut.http.client)
}

tasks.withType<Test> {
    useJUnitPlatform()
}

micronautBuild {
    binaryCompatibility {
        enabledAfter("5.1.0")
    }
    // The tests assert the English messages
    systemProperty("user.language", "en")
}
