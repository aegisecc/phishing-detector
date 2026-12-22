-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod
-keep class dev.phishguard.** { *; }
# dnsjava optional integrations not present on Android
-dontwarn org.xbill.DNS.**
-dontwarn javax.naming.**
-dontwarn com.sun.jna.**
-dontwarn lombok.**
-dontwarn org.slf4j.**
-dontwarn sun.net.spi.nameservice.**
-keep class org.xbill.DNS.** { *; }
# OkHttp / jsoup optional deps
-dontwarn okhttp3.internal.platform.**
-dontwarn org.conscrypt.**
-dontwarn org.bouncycastle.**
-dontwarn org.openjsse.**
-dontwarn org.jspecify.annotations.**
-dontwarn com.google.re2j.**
