# Keep Google AI Edge LiteRT-LM JNI and reflection entrypoints intact
-keep class com.google.ai.edge.litertlm.** { *; }
-dontwarn com.google.ai.edge.litertlm.**
