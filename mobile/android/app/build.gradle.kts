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
        versionCode = 3
        versionName = "1.4.1"
        // Merkezi hizmetin adresi (CI'da GECIT_DEFAULT_SERVER ile). Boşsa uygulama sunucu adresini sorar.
        buildConfigField("String", "DEFAULT_SERVER", "\"" + (System.getenv("GECIT_DEFAULT_SERVER") ?: "") + "\"")
    }
    buildFeatures { buildConfig = true }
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
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = signingConfigs.getByName(if (ks != null) "release" else "debug")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}
dependencies {
    // X25519 ve ML-KEM-768 (FIPS 203) için. Android'in yerleşik kripto API'sinde ML-KEM yok.
    implementation("org.bouncycastle:bcprov-jdk18on:1.80")
}
