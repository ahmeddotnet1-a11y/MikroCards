plugins { id("com.android.application"); id("org.jetbrains.kotlin.android") }
android {
    namespace = "com.mikrocards.app"
    compileSdk = 34
    defaultConfig { applicationId = "com.mikrocards.app"; minSdk = 24; targetSdk = 34; versionCode = 1; versionName = "0.1.0" }
    signingConfigs { getByName("debug") { storeFile = file("mkc-debug.keystore"); storePassword = "android"; keyAlias = "androiddebugkey"; keyPassword = "android" } }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
    kotlinOptions { jvmTarget = "17" }
}
