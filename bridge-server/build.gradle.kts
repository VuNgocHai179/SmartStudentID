// Runs the security acceptance suite under JUnit 5, so Gradle (and an IDE's test view) lists every case with a
// green or red mark and writes the HTML report build/reports/tests/test/index.html. The server itself is still
// built and started by start-bridge-server.bat; this build is for tests only.
plugins {
    java
}

repositories {
    mavenCentral()
}

sourceSets {
    main {
        java {
            setSrcDirs(listOf("src", "jcide-viewer"))
            // The viewer windows are a separate tool; the bridge needs only the log it writes
            exclude("DebugShellWindow.java", "JcideDebugViewer.java")
        }
        resources.setSrcDirs(listOf("web"))
    }
    test {
        java.setSrcDirs(listOf("test", "test-junit"))
        resources.setSrcDirs(emptyList<String>())
    }
}

dependencies {
    implementation(fileTree("lib") { include("*.jar") })
    testImplementation(platform("org.junit:junit-bom:5.11.4"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    // Drives Chrome through the web console for the UI cases, which photograph the screen of each case
    testImplementation("org.seleniumhq.selenium:selenium-java:4.27.0")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.withType<JavaCompile>().configureEach {
    options.encoding = "UTF-8"
}

tasks.test {
    useJUnitPlatform()
    // The suite refuses to run beside a real database, so it runs in a fresh folder of its own
    val work = layout.buildDirectory.dir("security-work")
    workingDir = work.get().asFile
    doFirst {
        delete(work)
        work.get().asFile.mkdirs()
    }
    systemProperty("security.report.dir", layout.buildDirectory.dir("reports/security").get().asFile.absolutePath)
    jvmArgs("-Dfile.encoding=UTF-8", "-Dstdout.encoding=UTF-8")
    // The cases share one in-process bridge and run in the order they are declared
    maxParallelForks = 1
    outputs.upToDateWhen { false }
    testLogging {
        events("passed", "failed")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}
