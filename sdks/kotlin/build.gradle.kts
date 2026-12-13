import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    `java-library`
    `maven-publish`
    kotlin("jvm") version "2.2.10"
    kotlin("plugin.serialization") version "2.2.10"
}

val resolvedGroup = providers.gradleProperty("group")
    .orElse(providers.environmentVariable("GROUP"))
    .orElse("dev.cloudrelay")
    .get()
val resolvedArtifactId = providers.gradleProperty("artifactId")
    .orElse(providers.environmentVariable("ARTIFACT"))
    .orElse("cloud-relay-sdk")
    .get()
val resolvedVersion = providers.gradleProperty("version")
    .orElse(providers.environmentVariable("VERSION"))
    .orElse("1.0.0")
    .get()

group = resolvedGroup
version = resolvedVersion

repositories {
    mavenCentral()
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
    withSourcesJar()
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

dependencies {
    api("com.squareup.okhttp3:okhttp:4.12.0")
    api("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.1")
    api("org.jetbrains.kotlinx:kotlinx-serialization-json:1.8.1")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.10.1")
    testImplementation("com.squareup.okhttp3:mockwebserver:4.12.0")
}

publishing {
    publications {
        create<MavenPublication>("maven") {
            from(components["java"])
            groupId = resolvedGroup
            artifactId = resolvedArtifactId
            version = resolvedVersion

            pom {
                name.set("Cloud Relay Kotlin SDK")
                description.set("Zero-knowledge E2EE WebSocket relay and ephemeral blob client SDK for Kotlin/JVM and Android.")
                url.set("https://github.com/mluparu/cloud-relay")
                licenses {
                    license {
                        name.set("MIT License")
                        url.set("https://opensource.org/licenses/MIT")
                    }
                }
            }
        }
    }
}
