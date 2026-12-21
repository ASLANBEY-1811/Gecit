plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "app.gecit"
    compileSdk = 35
    defaultConfig {
        applicationId = "app.gecit"
        minSdk = 29 // TLS 1.3 için Android 10+
        targetSdk = 35
        versionCode = 1
        versionName = "1.0.0"
    }
    // İmza: GECIT_KEYSTORE ortam değişkeni varsa (CI gizli anahtarı) onunla,
    // yoksa hata ayıklama anahtarıyla imzalanır (telefona yine kurulabilir).
    val ks = System.getenv("GECIT_KEYSTORE")
    signingConfigs {
        if (ks != null) create("release") {
            storeFile = file(ks)
            storePassword = System.getenv("GECIT_KEYSTORE_PASSWORD")
            keyAlias = System.getenv("GECIT_KEY_ALIAS") ?: "gecit"
            keyPassword = System.getenv("GECIT_KEY_PASSWORD") ?: System.getenv("GECIT_KEYSTORE_PASSWORD")
        }
    }
    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"))
            signingConfig = signingConfigs.getByName(if (ks != null) "release" else "debug")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}
// Harici kütüphane yok: yalnızca Android SDK. / No third-party dependencies.
