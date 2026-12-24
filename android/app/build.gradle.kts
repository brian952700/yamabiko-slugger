plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
    id("org.jetbrains.kotlin.plugin.serialization")
}

android {
    namespace = "com.theslugger.yamabiko"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.theslugger.yamabiko"
        minSdk = 26
        targetSdk = 35
        versionCode = (System.getenv("YAMABIKO_BUILD")?.toIntOrNull() ?: 32)
        versionName = System.getenv("YAMABIKO_VERSION")?.takeIf { it.isNotBlank() } ?: "3.1.0"

        vectorDrawables {
            useSupportLibrary = true
        }
    }

    val releaseKeystorePath = System.getenv("ANDROID_KEYSTORE_PATH")?.takeIf { it.isNotBlank() }
    val hasReleaseKeystore = releaseKeystorePath != null && file(releaseKeystorePath).exists()
    val requireReleaseSigning = System.getenv("CI").equals("true", ignoreCase = true) ||
        System.getenv("ANDROID_REQUIRE_RELEASE_SIGNING").equals("true", ignoreCase = true)

    signingConfigs {
        if (hasReleaseKeystore) {
            create("release") {
                storeFile = file(releaseKeystorePath!!)
                storePassword = System.getenv("ANDROID_KEYSTORE_PASSWORD") ?: ""
                keyAlias = System.getenv("ANDROID_KEY_ALIAS") ?: "yamabiko"
                keyPassword = System.getenv("ANDROID_KEY_PASSWORD") ?: (System.getenv("ANDROID_KEYSTORE_PASSWORD") ?: "")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            signingConfig = when {
                hasReleaseKeystore -> signingConfigs.getByName("release")
                requireReleaseSigning -> null // Fail-closed in CI / release-signing mode; never fall back to debug key.
                else -> signingConfigs.getByName("debug") // Fallback for local unsigned sideloadable dev builds.
            }
        }
        debug {
            isMinifyEnabled = false
        }
    }

    // Fail-closed: refuse release packaging if CI=true or ANDROID_REQUIRE_RELEASE_SIGNING=true without a valid keystore.
    gradle.taskGraph.whenReady {
        val executingReleasePackaging = allTasks.any { task ->
            task.project == project && (
                task.name.equals("assembleRelease", ignoreCase = true) ||
                    task.name.equals("bundleRelease", ignoreCase = true) ||
                    task.name.equals("packageRelease", ignoreCase = true) ||
                    task.name.equals("validateSigningRelease", ignoreCase = true) ||
                    task.name.equals("signReleaseBundle", ignoreCase = true)
                )
        }
        if (executingReleasePackaging && requireReleaseSigning && !hasReleaseKeystore) {
            throw GradleException(
                "Release signing is required (CI=true or ANDROID_REQUIRE_RELEASE_SIGNING=true), " +
                    "but ANDROID_KEYSTORE_PATH is missing or does not exist. " +
                    "Refusing to fall back to the debug keystore for a release build."
            )
        }
    }

    val generatedLegalAssetsDir = layout.buildDirectory.dir("generated/assets/legal")
    val repoRootDir = rootProject.projectDir.parentFile
    val legalNoticeFiles = listOf("LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md")
        .map { repoRootDir.resolve(it) }

    val copyLegalNoticesToAssets = tasks.register<Sync>("copyLegalNoticesToAssets") {
        description = "Copies root LICENSE, NOTICE, and THIRD_PARTY_NOTICES.md into generated APK assets."
        group = "legal"
        from(legalNoticeFiles)
        into(generatedLegalAssetsDir)
    }

    sourceSets {
        getByName("main") {
            assets.srcDir(copyLegalNoticesToAssets)
        }
    }

    tasks.configureEach {
        if (name == "preBuild") {
            dependsOn(copyLegalNoticesToAssets)
        }
    }

    testOptions {
        unitTests.all {
            it.useJUnitPlatform()
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

dependencies {
    implementation(project(":tsubasa-core"))

    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.7.3")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")

    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")

    val composeBom = platform("androidx.compose:compose-bom:2024.12.01")
    implementation(composeBom)
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")

    debugImplementation("androidx.compose.ui:ui-tooling")

    testImplementation(kotlin("test"))
    testImplementation("org.junit.jupiter:junit-jupiter:5.11.3")
}
