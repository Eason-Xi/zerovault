# 保留 JNI 桥接类与全部 native 方法签名
-keep class cc.aiwfg.zerovault.crypto.NativeCryptoBridge {
    native <methods>;
}

# 保留 kotlinx.serialization 模型类与伴生序列化器
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class cc.aiwfg.zerovault.model.**$$serializer { *; }
-keepclassmembers class cc.aiwfg.zerovault.model.** {
    *** Companion;
}
-keepclasseswithmembers class cc.aiwfg.zerovault.model.** {
    kotlinx.serialization.KSerializer serializer(...);
}
