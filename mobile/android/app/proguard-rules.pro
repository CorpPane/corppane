# Regras ProGuard/R8 da casca Capacitor 8 Android do CorpPane
-keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod

# Preserva plugins e métodos @PluginMethod invocados via reflexão pelo Bridge Capacitor
-keep @com.getcapacitor.annotation.CapacitorPlugin class * { *; }
-keepclassmembers class * {
    @com.getcapacitor.PluginMethod <methods>;
}

# Preserva classes e objetos da ponte nativa e contratos
-keep class com.orquestrador.mobile.** { *; }
