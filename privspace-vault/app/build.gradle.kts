plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
}

android {
    namespace = "io.syscal.helper"
    compileSdk = 36

    defaultConfig {
        applicationId = "io.syscal.helper"
        minSdk = 31
        targetSdk = 36
        versionCode = 130
        versionName = "1.3.0"
    }

    // CI passes the release key in through the environment. Locally the debug keystore does.
    val ciKeystore = System.getenv("KEYSTORE_FILE")?.takeIf { it.isNotEmpty() }?.let(::file)
    val localKeystore = file("C:/Android/.android/debug.keystore")
    signingConfigs {
        if (ciKeystore != null) {
            create("installed") {
                storeFile = ciKeystore
                storePassword = System.getenv("KEYSTORE_PASSWORD")
                keyAlias = System.getenv("KEY_ALIAS")
                keyPassword = System.getenv("KEY_PASSWORD")
            }
        } else if (localKeystore.exists()) {
            create("installed") {
                storeFile = localKeystore
                storePassword = "android"
                keyAlias = "androiddebugkey"
                keyPassword = "android"
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            signingConfig = signingConfigs.findByName("installed") ?: signingConfigs.getByName("debug")
        }
    }

    testOptions {
        unitTests.isIncludeAndroidResources = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    buildFeatures {
        buildConfig = true
    }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.appcompat)
    implementation(libs.material)
    implementation(libs.androidx.activity)
    implementation(libs.androidx.biometric)
    implementation(libs.androidx.recyclerview)

    testImplementation(libs.junit)
    testImplementation(libs.robolectric)
}

// RootBridge runs "su" from the PATH: give the tests one that only pretends (needs a Unix shell).
tasks.withType<Test>().configureEach {
    environment("FAKE_SU", layout.buildDirectory.dir("fake-su").get().asFile.path)
    environment("PATH", file("src/test/bin").path + File.pathSeparator + System.getenv("PATH"))
    maxParallelForks = 1
    testLogging { events("failed"); exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL }
}
