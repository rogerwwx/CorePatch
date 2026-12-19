package org.lsposed.corepatch.hook

import android.annotation.SuppressLint
import org.lsposed.corepatch.Config
import org.lsposed.corepatch.XposedHelper.deoptimizeMethods
import org.lsposed.corepatch.XposedHelper.hookBefore
import org.lsposed.corepatch.XposedHelper.hostClassLoader

object ApkSigningBlockUtilsHook : BaseHook() {
    override val name = "ApkSigningBlockUtilsHook"

    @SuppressLint("PrivateApi")
    override fun hook() {
        val apkSigningBlockUtilsClazz =
            hostClassLoader.loadClass("android.util.apk.ApkSigningBlockUtils")

        // Deoptimize callers before hooking so ART does not inline verifyIntegrity* or MessageDigest.isEqual
        deoptimizeMethods(
            apkSigningBlockUtilsClazz,
            "verifyIntegrity",
            "verifyIntegrityFor1MbChunkBasedAlgorithm",
            "verifyIntegrityForVerityBasedAlgorithm",
        )
        deoptimizeMethods("android.util.apk.ApkSignatureSchemeV2Verifier", "verify", "verifySigner")
        deoptimizeMethods(
            "android.util.apk.ApkSignatureSchemeV3Verifier",
            "verify",
            "verifySigner",
            "verifyV31Signers",
            "verifyV32Signers",
        )

        // Bypass V2/V3 integrity verification directly instead of relying solely on MessageDigest.isEqual
        apkSigningBlockUtilsClazz.declaredMethods
            .filter { m -> m.name == "verifyIntegrity" && m.returnType == Void.TYPE }
            .forEach { method ->
                hookBefore(method) { callback ->
                    if (Config.isBypassVerificationEnabled()) {
                        callback.returnAndSkip(null)
                    }
                }
            }

        apkSigningBlockUtilsClazz.declaredMethods
            .filter { m -> m.name == "verifyIntegrityFor1MbChunkBasedAlgorithm" && m.returnType == Void.TYPE }
            .forEach { method ->
                hookBefore(method) { callback ->
                    if (Config.isBypassVerificationEnabled()) {
                        callback.returnAndSkip(null)
                    }
                }
            }

        // https://cs.android.com/android/platform/superproject/+/android-9.0.0_r61:frameworks/base/core/java/android/util/apk/ApkSigningBlockUtils.java;l=303
        apkSigningBlockUtilsClazz.declaredMethods
            .filter { m -> m.name == "parseVerityDigestAndVerifySourceLength" }
            .forEach { method ->
                hookBefore(method) { callback ->
                    if (Config.isBypassVerificationEnabled()) {
                        callback.returnAndSkip((callback.args[0] as ByteArray).copyOfRange(0, 32))
                    }
                }
            }

        apkSigningBlockUtilsClazz.declaredMethods
            .filter { m -> m.name == "verifyIntegrityForVerityBasedAlgorithm" && m.returnType == Void.TYPE }
            .forEach { method ->
                hookBefore(method) { callback ->
                    if (Config.isBypassVerificationEnabled()) {
                        callback.returnAndSkip(null)
                    }
                }
            }
    }
}
