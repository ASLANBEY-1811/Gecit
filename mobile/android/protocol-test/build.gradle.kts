// Android protokol katmanını (Tunnel.kt, MeshControl.kt, proto/) JVM'de derleyip
// gerçek Go sunucusuna karşı çalıştırır. CI: .github/workflows/build.yml
plugins {
    kotlin("jvm") version "2.1.0"
    application
}
repositories { mavenCentral() }
dependencies { implementation("org.bouncycastle:bcprov-jdk18on:1.80") }
kotlin { jvmToolchain(17) }
sourceSets {
    main {
        kotlin {
            srcDir("../app/src/main/java")
            srcDir("src")
            include("app/gecit/Tunnel.kt", "app/gecit/MeshControl.kt", "app/gecit/proto/**",
                "app/gecit/ProfileStub.kt", "app/gecit/UdpHarness.kt", "app/gecit/Login.kt")
        }
    }
}
application { mainClass.set("app.gecit.UdpHarnessKt") }
