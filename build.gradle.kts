plugins {
    java
    id("org.springframework.boot") version "4.1.2"
    id("io.spring.dependency-management") version "1.1.7"
}

group = "cc.tmp0"
version = "1.0.0"

java {
    toolchain {
        languageVersion = JavaLanguageVersion.of(25)
    }
}

repositories {
    mavenCentral()
}

// Versions not managed by the Spring Boot BOM
val bucket4jVersion = "8.21.0"
val commonsImagingVersion = "1.0.0-alpha6"
val pdfboxVersion = "3.0.8"
val tikaVersion = "3.3.3"
val jlineVersion = "4.5.0"
val commonmarkVersion = "0.31.0"
val awsSdkVersion = "2.61.1"

dependencies {
    implementation("org.springframework.boot:spring-boot-starter-webmvc")
    implementation("org.springframework.boot:spring-boot-starter-websocket")
    implementation("org.springframework.boot:spring-boot-starter-data-jpa")
    implementation("org.springframework.boot:spring-boot-starter-thymeleaf")
    implementation("org.springframework.boot:spring-boot-starter-validation")
    implementation("org.springframework.boot:spring-boot-starter-security-oauth2-client")
    implementation("org.springframework.security:spring-security-crypto")
    runtimeOnly("org.postgresql:postgresql")

    // Jackson 3 Blackbird: faster property access via LambdaMetafactory instead of reflection
    implementation("tools.jackson.module:jackson-module-blackbird")

    // Monitoring and metrics
    implementation("org.springframework.boot:spring-boot-starter-actuator")
    runtimeOnly("io.micrometer:micrometer-registry-prometheus")

    // Caffeine: rate-limit buckets and hash caches
    implementation("com.github.ben-manes.caffeine:caffeine")

    // Bucket4j token-bucket rate limiting (relocated from bucket4j-core to bucket4j_jdk17-core)
    implementation("com.bucket4j:bucket4j_jdk17-core:$bucket4jVersion")

    // Metadata stripping for privacy. Images are handled by cc.tmp0.util.ImageMetadataStripper;
    // PDFBox rewrites the document properties of PDFs.
    implementation("org.apache.pdfbox:pdfbox:$pdfboxVersion")

    // Apache Tika: MIME type detection from content
    // SECURITY: keep >= 3.2.3 — 3.0.0-3.2.1 are vulnerable to CVE-2025-66516 (XXE/RCE)
    implementation("org.apache.tika:tika-core:$tikaVersion")

    // Markdown for blog posts, rendered on the server with raw HTML escaped
    implementation("org.commonmark:commonmark:$commonmarkVersion")
    implementation("org.commonmark:commonmark-ext-gfm-tables:$commonmarkVersion")

    // JLine 4: terminal, line editing, tab-completion, history and rendering of the admin console.
    // The bundle carries every module (terminal providers FFM/JNI/exec/dumb, reader, widgets).
    implementation("org.jline:jline:$jlineVersion")

    // S3 (or any S3-compatible store) holds the encrypted uploads. Synchronous client over
    // Apache HttpClient 5 only; the Netty client for async use and the deprecated Apache 4 one are left out.
    implementation(platform("software.amazon.awssdk:bom:$awsSdkVersion"))
    implementation("software.amazon.awssdk:s3") {
        exclude(group = "software.amazon.awssdk", module = "netty-nio-client")
        exclude(group = "software.amazon.awssdk", module = "apache-client")
    }
    implementation("software.amazon.awssdk:apache5-client")

    compileOnly("org.projectlombok:lombok")
    annotationProcessor("org.projectlombok:lombok")

    testImplementation("org.springframework.boot:spring-boot-starter-test")
    // Spring Boot 4 moved MockMvc's auto-configuration out of spring-boot-test-autoconfigure
    // into its own module, so @AutoConfigureMockMvc needs this on top of the starter.
    testImplementation("org.springframework.boot:spring-boot-starter-webmvc-test")

    // Integration tests start their own PostgreSQL in Docker; versions come from the Boot BOM
    testImplementation("org.springframework.boot:spring-boot-testcontainers")
    testImplementation("org.testcontainers:testcontainers-junit-jupiter")
    testImplementation("org.testcontainers:testcontainers-postgresql")
    // Writes and reads EXIF in test images, as a second opinion on our own stripper. It used
    // to parse every uploaded JPEG in production; an alpha release has no place there.
    testImplementation("org.apache.commons:commons-imaging:$commonsImagingVersion")
    // Gradle 9 no longer brings the launcher along
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.withType<JavaCompile> {
    options.encoding = "UTF-8"
    options.compilerArgs.add("-Xlint:all,-serial,-processing")
}

// The CLI lives in cli/ and is also what the server hands out at /api/v1/cli/*. It is copied onto
// the classpath here rather than kept a second time under src/main/resources, where the copy had
// fallen behind the original.
tasks.named<ProcessResources>("processResources") {
    from("cli") {
        include("tmp0.js", "package.json")
        into("cli")
    }
}

// JLine, the terminal under the admin console, calls native code through the FFM API. Java 25 warns
// about that (and a later release will refuse it) unless native access is granted explicitly.
val enableNativeAccess = "--enable-native-access=ALL-UNNAMED"

tasks.withType<Test> {
    useJUnitPlatform()
    jvmArgs(enableNativeAccess)
}

tasks.named<org.springframework.boot.gradle.tasks.run.BootRun>("bootRun") {
    jvmArgs(enableNativeAccess)
    // Forward the keyboard to the JVM, otherwise the admin console reads EOF under `./gradlew bootRun`
    standardInput = System.`in`
}

// Read by the JVM for `java -jar`, so the server needs no extra flag
tasks.named<org.springframework.boot.gradle.tasks.bundling.BootJar>("bootJar") {
    manifest {
        attributes("Enable-Native-Access" to "ALL-UNNAMED")
    }
}
