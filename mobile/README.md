# Geçit mobil uygulamaları / mobile apps

> APK ve imzasız iOS paketi her sürümde GitHub Actions ile otomatik derlenir (`.github/workflows/build.yml`).
> The APK and an unsigned iOS build are produced automatically by GitHub Actions.
>
> **Android imza anahtarı (önerilir):** Sabit bir anahtar olmazsa her sürüm farklı bir hata ayıklama
> anahtarıyla imzalanır ve güncellemek için eskisini kaldırmak gerekir. Sabit anahtar için depo
> ayarlarında *Secrets → Actions* altına `ANDROID_KEYSTORE_BASE64` (keystore dosyasının base64'ü) ve
> `ANDROID_KEYSTORE_PASSWORD` ekleyin (takma ad: `gecit`).

Mobil uygulamalar sunucu tüneline bağlanır (tüm trafik veya yalnızca VPN ağı). Mesh'teki diğer
cihazlara sunucu üzerinden ulaşırlar; telefondan doğrudan P2P bağlantı henüz yok.

Mobile apps connect through the server tunnel and reach mesh devices via the server; direct P2P from
phones isn't implemented yet.

## Android

1. Android Studio'yu (Ladybug veya yenisi) kurun ve `mobile/android` klasörünü açın.
2. Gradle eşitlemesi bitince **Run** ile telefona yükleyin (Android 10+).
3. Uygulamada bağlantı adresini (`gecit://…`) yapıştırın veya telefonda bağlantıya dokunun.

İmzalı APK: **Build → Generate Signed App Bundle / APK**.

Protokol testi (isteğe bağlı): `protocol-test/Harness.kt`, `Tunnel.kt` ile birlikte JVM'de
derlenip bir sunucuya karşı çalıştırılabilir.

## iPhone / iPad (iOS 15+)

Gereken: Mac, Xcode 15+, **ücretli Apple Developer hesabı** (Network Extension yetkisi için).

1. `brew install xcodegen`, sonra `cd mobile/ios && xcodegen generate`.
2. Oluşan `Gecit.xcodeproj`'u Xcode'da açın.
3. Her iki hedefte (*Gecit*, *GecitTunnel*) *Signing & Capabilities* → **Team** olarak geliştirici
   hesabınızı seçin. Bundle ID'ler size ait olmalıdır; gerekirse `app.gecit.ios` önekini değiştirin.
4. Gerçek cihazda çalıştırın (simülatör VPN desteklemez).
