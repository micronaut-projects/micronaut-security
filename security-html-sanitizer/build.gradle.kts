plugins {
    id("io.micronaut.build.internal.security-module")
}

dependencies {
    api(mn.micronaut.http)
    api(projects.micronautSecurity)
    api(libs.managed.owasp.java.html.sanitizer)
    compileOnly(mnValidation.micronaut.validation)
    testAnnotationProcessor(mnValidation.micronaut.validation.processor)
    testImplementation(mnValidation.micronaut.validation)
}

tasks.withType<Test> {
    useJUnitPlatform()
}

micronautBuild {
    binaryCompatibility {
        enabledAfter("5.1.0")
    }
}
