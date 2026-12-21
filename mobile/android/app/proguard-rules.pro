# BouncyCastle: Android'de olmayan isteğe bağlı JDK sınıflarına başvurur.
-dontwarn javax.naming.**
-dontwarn org.bouncycastle.**
-keep class org.bouncycastle.pqc.crypto.mlkem.** { *; }
-keep class org.bouncycastle.crypto.agreement.X25519Agreement { *; }
