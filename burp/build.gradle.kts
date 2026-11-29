// Burp Suite extension for mangwon (Montoya API).
//
//   ./gradlew test jar   ->   build/libs/mangwon-burp.jar
//
// Load the jar in Burp: Extensions > Installed > Add > Java.

plugins {
    java
}

group = "io.github.d0hy30n"
version = "0.1.0"

repositories {
    mavenCentral()
}

dependencies {
    // Provided by Burp at runtime: compileOnly keeps it out of the jar.
    compileOnly("net.portswigger.burp.extensions:montoya-api:2025.5")
    implementation("com.google.code.gson:gson:2.14.0")

    testImplementation("net.portswigger.burp.extensions:montoya-api:2025.5")
    testImplementation(platform("org.junit:junit-bom:5.12.2"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testImplementation("org.junit.jupiter:junit-jupiter-params")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.withType<JavaCompile>().configureEach {
    // Bytecode for Java 17, which every current Burp release can run.
    options.release.set(17)
    options.compilerArgs.addAll(listOf("-Xlint:all", "-Werror"))
}

tasks.test {
    useJUnitPlatform()
    systemProperty("java.awt.headless", "true")
}

// One self-contained jar: Burp loads a single file, so Gson goes inside.
tasks.jar {
    archiveFileName.set("mangwon-burp.jar")
    from(configurations.runtimeClasspath.get().map { if (it.isDirectory) it else zipTree(it) })
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE
    exclude("module-info.class", "META-INF/versions/**/module-info.class", "META-INF/*.SF", "META-INF/*.RSA", "META-INF/*.DSA")
}
