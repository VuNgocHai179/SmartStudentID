import java.util.Properties
import javax.inject.Inject
import org.gradle.process.ExecOperations

plugins {
    alias(libs.plugins.android.application)
}

/**
 * Puts the certificate of this PC's bridge in the app, which trusts no other. The bridge uses the same key file; whichever
 * of the two runs first makes it.
 */
abstract class BridgeCertificateTask @Inject constructor(private val execOperations: ExecOperations) : DefaultTask() {
    @get:InputFile
    abstract val source: RegularFileProperty

    /** Only watched, for a changed key. A collection, because the file may not exist yet. */
    @get:InputFiles
    abstract val keystore: ConfigurableFileCollection

    @get:Internal
    abstract val projectRoot: DirectoryProperty

    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @TaskAction
    fun export() {
        execOperations.exec {
            workingDir = projectRoot.get().asFile
            commandLine(
                System.getProperty("java.home") + "/bin/java", source.get().asFile.path,
                outputDir.get().file("bridge-cert.pem").asFile.path
            )
        }
    }
}

val bridgeCertificate = tasks.register<BridgeCertificateTask>("bridgeCertificate") {
    source = rootProject.layout.projectDirectory.file("bridge-server/src/BridgeTls.java")
    keystore.from(rootProject.layout.projectDirectory.file("bridge-server/data/bridge-tls.p12"))
    projectRoot = rootProject.layout.projectDirectory
}

androidComponents {
    onVariants { variant ->
        variant.sources.resources!!.addGeneratedSourceDirectory(bridgeCertificate, BridgeCertificateTask::outputDir)
    }
}

/**
 * The PC's fixed address on a VPN such as Tailscale, for phones on another network. Set in local.properties, for example
 * bridge.remoteHost=100.64.1.2; without it the app only finds the bridge over USB, Wi-Fi or a hotspot.
 */
val bridgeRemoteHost = Properties().apply {
    load(providers.fileContents(rootProject.layout.projectDirectory.file("local.properties")).asText.getOrElse("").reader())
}.getProperty("bridge.remoteHost", "").trim()
require(Regex("[A-Za-z0-9.-]*").matches(bridgeRemoteHost)) {
    "bridge.remoteHost in local.properties must be only an address or a name, without https:// or a port: $bridgeRemoteHost"
}

android {
    namespace = "com.example.smartstudentid"
    compileSdk {
        version = release(36) {
            minorApiLevel = 1
        }
    }

    defaultConfig {
        applicationId = "com.example.smartstudentid"
        minSdk = 24
        targetSdk = 36
        versionCode = 1
        versionName = "1.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        buildConfigField("String", "BRIDGE_REMOTE_HOST", "\"$bridgeRemoteHost\"")
    }

    buildFeatures {
        viewBinding = true
        buildConfig = true
    }

    buildTypes {
        release {
            // Enable R8 code obfuscation and resource shrinking (SEC-06 & OPT-08)
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
}

dependencies {
    implementation(libs.activity.ktx)
    implementation(libs.appcompat)
    implementation(libs.constraintlayout)
    implementation(libs.material)
    implementation(libs.viewpager2)
    implementation(libs.recyclerview)

    // Mobile Security (MASVS-STORAGE): EncryptedSharedPreferences + MasterKey AES-256-GCM
    implementation(libs.security.crypto)

    // Mobile Optimization & Dynamic 30s QR: ZXing Core + lightweight Gson
    implementation(libs.zxing.core)
    implementation(libs.gson)

    // CameraX for live lecturer QR scanning
    implementation(libs.camera.core)
    implementation(libs.camera.camera2)
    implementation(libs.camera.lifecycle)
    implementation(libs.camera.view)

    testImplementation(libs.junit)
    androidTestImplementation(libs.espresso.core)
    androidTestImplementation(libs.ext.junit)
}
