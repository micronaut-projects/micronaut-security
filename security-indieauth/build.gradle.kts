import io.micronaut.build.TestFramework

plugins {
    id("io.micronaut.build.internal.security-module")
}
dependencies {
    api(projects.micronautSecurityOauth2)
    // the outbound requests to user supplied URLs need the Netty client, whose address resolver blocks private addresses
    implementation(mn.micronaut.http.client)
    implementation(mnReactor.micronaut.reactor)
    implementation(libs.jsoup)
    compileOnly(mn.micronaut.http.server)
    compileOnly(mnSession.micronaut.session)

    testImplementation(mn.micronaut.http.server.netty)
    testImplementation(libs.awaitility)
    testImplementation(mnSerde.micronaut.serde.jackson)
    testImplementation(projects.micronautSecurityJwt)
    testImplementation(projects.micronautSecuritySession)
}
micronautBuild {
    binaryCompatibility.enabledAfter("5.6.0")
    testFramework = TestFramework.JUNIT6
}
