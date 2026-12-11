import org.apache.tools.ant.filters.ReplaceTokens

plugins {
    id("io.micronaut.minimal.application") version "5.1.0"
    id("com.gradleup.shadow") version "9.4.1"
}

version = "0.1"
group = "example.micronaut"

repositories {
    mavenCentral()
}

dependencies {
    annotationProcessor("io.micronaut.data:micronaut-data-processor")
    annotationProcessor("io.micronaut:micronaut-http-validation")
    annotationProcessor("io.micronaut.serde:micronaut-serde-processor")
    annotationProcessor("io.micronaut.validation:micronaut-validation-processor")
    annotationProcessor(projects.micronautSecurityProcessor)
    implementation("io.micronaut.data:micronaut-data-jdbc")
    implementation("io.micronaut.liquibase:micronaut-liquibase")
    implementation("io.micronaut.reactor:micronaut-reactor")
    implementation("io.micronaut.serde:micronaut-serde-jackson")
    implementation("io.micronaut.sql:micronaut-jdbc-hikari")
    implementation("io.micronaut.validation:micronaut-validation")
    implementation("io.micronaut.views:micronaut-views-thymeleaf")
    implementation(projects.micronautSecurityCsrf)
    implementation(projects.micronautSecurityJwt)
    implementation(projects.micronautSecurityOauth2)
    implementation(projects.micronautSecurityPasswordArgon2Bouncycastle)
    implementation(projects.micronautSecuritySession)
    implementation("org.slf4j:jul-to-slf4j")
    compileOnly("io.micronaut:micronaut-http-client")
    runtimeOnly("ch.qos.logback:logback-classic")
    runtimeOnly("com.h2database:h2")
    runtimeOnly(libs.bootstrap)
    testImplementation("io.micronaut:micronaut-http-client")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

application {
    mainClass = "example.micronaut.Application"
}

java {
    sourceCompatibility = JavaVersion.toVersion("25")
    targetCompatibility = JavaVersion.toVersion("25")
}

micronaut {
    version = libs.versions.micronaut.platform.get()
    runtime("netty")
    testRuntime("junit5")
    processing {
        incremental(true)
        annotations("example.micronaut.*")
    }
}

// The Bootstrap WebJar keeps its files in a versioned folder. The static resource mapping in
// application.properties is given the version of the version catalog.
tasks.named<ProcessResources>("processResources") {
    val bootstrapVersion = libs.versions.bootstrap.get()
    inputs.property("bootstrapVersion", bootstrapVersion)
    filesMatching("application.properties") {
        filter<ReplaceTokens>("tokens" to mapOf("bootstrapVersion" to bootstrapVersion))
    }
}

// https://docs.gradle.org/current/userguide/upgrading_major_version_9.html#test_task_fails_when_no_tests_are_discovered
tasks.withType<AbstractTestTask>().configureEach {
    failOnNoDiscoveredTests = false
}
