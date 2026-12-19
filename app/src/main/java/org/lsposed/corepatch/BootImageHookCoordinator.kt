package org.lsposed.corepatch

import android.annotation.SuppressLint
import android.content.pm.Signature
import android.os.Build
import org.lsposed.corepatch.XposedHelper.deoptimizeMethods
import org.lsposed.corepatch.XposedHelper.findClassIfExists
import org.lsposed.corepatch.XposedHelper.hookAfter
import org.lsposed.corepatch.XposedHelper.hookBefore
import org.lsposed.corepatch.XposedHelper.hostClassLoader
import org.lsposed.corepatch.XposedHelper.log
import org.lsposed.corepatch.hook.BaseHook
import java.io.File
import java.lang.reflect.Method
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Coordinates hooks targeting boot-image classes (framework.jar / core-oj.jar) so they survive
 * ART's one-shot delayed `MapBootImageMethodsTask` (`mremap` of `/memfd:/boot-image-methods.art`),
 * which otherwise overwrites boot-image `ArtMethod` entrypoints hooked earlier in `system_server`.
 */
@SuppressLint("PrivateApi", "DiscouragedPrivateApi", "SoonBlockedPrivateApi")
object BootImageHookCoordinator {
    private const val TAG = "BootImageHookCoordinator"
    private const val BOOT_IMAGE_METHODS_TOKEN = "boot-image-methods"
    private const val JIT_ZYGOTE_TOKEN = "jit-zygote"
    private const val POLL_INTERVAL_MS = 1000L
    private const val FALLBACK_TIMEOUT_MS = 180_000L

    private val installed = AtomicBoolean(false)
    @Volatile
    private var pendingHooks: List<BaseHook> = emptyList()

    val isInstalled: Boolean
        get() = installed.get()

    fun installOrDefer(bootImageHooks: List<BaseHook>) {
        pendingHooks = bootImageHooks
        if (!shouldDeferForBootImageRemap()) {
            installBootImageHooksOnce("immediate")
            return
        }

        log("[$TAG] Deferring ${bootImageHooks.size} boot-image hooks until ART MapBootImageMethods completes")
        installBootPhaseSignatureFallback()
        installSessionTrigger()
        startMapsWatcher()
    }

    fun checkAndInstallIfReady(trigger: String) {
        if (installed.get()) return
        if (hasBootImageMethodsMapped()) {
            installBootImageHooksOnce(trigger)
        }
    }

    private fun shouldDeferForBootImageRemap(): Boolean {
        if (Build.VERSION.SDK_INT < 35) return false
        val state = inspectProcMaps()
        log("[$TAG] proc maps at startup: bootImageMethods=${state.hasBootImageMethods}, jitZygote=${state.hasJitZygote}")
        return !state.hasBootImageMethods && state.hasJitZygote
    }

    private data class MapsState(
        val hasBootImageMethods: Boolean,
        val hasJitZygote: Boolean,
    )

    private fun inspectProcMaps(): MapsState {
        var hasBootImageMethods = false
        var hasJitZygote = false
        runCatching {
            File("/proc/self/maps").useLines { lines ->
                for (line in lines) {
                    if (!hasBootImageMethods && line.contains(BOOT_IMAGE_METHODS_TOKEN)) {
                        hasBootImageMethods = true
                    }
                    if (!hasJitZygote && line.contains(JIT_ZYGOTE_TOKEN)) {
                        hasJitZygote = true
                    }
                    if (hasBootImageMethods && hasJitZygote) break
                }
            }
        }.onFailure { t ->
            log("[$TAG] Failed to inspect /proc/self/maps", t)
        }
        return MapsState(hasBootImageMethods, hasJitZygote)
    }

    private fun hasBootImageMethodsMapped(): Boolean {
        return runCatching {
            File("/proc/self/maps").useLines { lines ->
                lines.any { it.contains(BOOT_IMAGE_METHODS_TOKEN) }
            }
        }.getOrDefault(false)
    }

    @Synchronized
    private fun installBootImageHooksOnce(trigger: String) {
        if (!installed.compareAndSet(false, true)) return
        val hooks = pendingHooks
        log("[$TAG] Installing ${hooks.size} boot-image hooks (trigger=$trigger)")
        hooks.forEach { it.init() }
        log("[$TAG] Finished installing ${hooks.size} boot-image hooks (trigger=$trigger)")
    }

    /**
     * Phase-1 boot safety net (active only before MapBootImageMethodsTask runs):
     * Hooks top-level `ApkSignatureVerifier.verify` & `unsafeGetCertsWithoutVerification` so that
     * boot package scan (already-installed unsigned/modified APKs) and early installs succeed,
     * while leaving all Phase-2 targets (`verifyIntegrity*`, `verifyV1Signature`,
     * `getMinimumSignatureSchemeVersionForTargetSdk`, `StrictJarVerifier`, `MessageDigest`, etc.)
     * untouched in LSPlant's hook table until after `/memfd:/boot-image-methods.art` is mapped.
     */
    private fun installBootPhaseSignatureFallback() {
        runCatching {
            val verifierClazz = hostClassLoader.loadClass("android.util.apk.ApkSignatureVerifier")
            val signingDetailsClazz = hostClassLoader.loadClass("android.content.pm.SigningDetails")
            val signingDetailsCtor = signingDetailsClazz.declaredConstructors.first { ctor ->
                ctor.parameterCount == 2 &&
                    ctor.parameterTypes[0].componentType == Signature::class.java &&
                    ctor.parameterTypes[1] == Int::class.java
            }.apply { isAccessible = true }

            val parseResultClazz = findClassIfExists("android.content.pm.parsing.result.ParseResult")
                ?: return
            val isErrorMethod = parseResultClazz.getMethod("isError")

            val unsafeMethod = verifierClazz.declaredMethods.firstOrNull { m ->
                m.name == "unsafeGetCertsWithoutVerification" &&
                    m.parameterCount == 3 &&
                    m.parameterTypes[1] == String::class.java &&
                    m.parameterTypes[2] == Int::class.java &&
                    m.returnType == parseResultClazz
            }
            val verifyMethod = verifierClazz.declaredMethods.firstOrNull { m ->
                m.name == "verify" &&
                    m.parameterCount == 3 &&
                    m.parameterTypes[1] == String::class.java &&
                    m.parameterTypes[2] == Int::class.java &&
                    m.returnType == parseResultClazz
            }

            // Deoptimize callers (safe to re-deoptimize again in Phase 2 after remap)
            deoptimizeMethods("android.content.pm.parsing.FrameworkParsingPackageUtils", "getSigningDetails")
            deoptimizeMethods("com.android.internal.pm.pkg.parsing.ParsingPackageUtils", "getSigningDetails")
            deoptimizeMethods("com.android.server.pm.PackageSessionVerifier", "getSigningDetails")

            fun buildFallbackSuccess(input: Any): Any {
                val resetMethod = input.javaClass.getMethod("reset")
                val successMethod = input.javaClass.getMethod("success", Any::class.java)
                val dummyDetails = signingDetailsCtor.newInstance(
                    arrayOf(Signature(Constant.SIGNATURE)),
                    1,
                )
                resetMethod.invoke(input)
                return successMethod.invoke(input, dummyDetails)!!
            }

            if (unsafeMethod != null) {
                unsafeMethod.isAccessible = true
                hookBefore(unsafeMethod) { callback ->
                    if (!installed.get() && Config.isBypassVerificationEnabled()) {
                        callback.args[2] = 0
                    }
                }
                hookAfter(unsafeMethod) { callback ->
                    if (!installed.get() && Config.isBypassVerificationEnabled()) {
                        val res = callback.result
                        val failed = callback.throwable != null ||
                            (res != null && isErrorMethod.invoke(res) == true)
                        if (failed) {
                            val input = callback.args[0] ?: return@hookAfter
                            callback.result = buildFallbackSuccess(input)
                            callback.throwable = null
                        }
                    }
                }
            }

            if (verifyMethod != null && unsafeMethod != null) {
                hookBefore(verifyMethod) { callback ->
                    if (installed.get() || !Config.isBypassVerificationEnabled()) return@hookBefore
                    // If MapBootImageMethods already completed, install Phase-2 hooks synchronously now
                    // and fall through to normal verify() with all real hooks active.
                    checkAndInstallIfReady("verify-fallback")
                    if (installed.get()) return@hookBefore

                    val input = callback.args[0] ?: return@hookBefore
                    val apkPath = callback.args[1] as? String ?: return@hookBefore
                    try {
                        val res = unsafeMethod.invoke(null, input, apkPath, 0)
                        if (res != null && isErrorMethod.invoke(res) == false) {
                            callback.returnAndSkip(res)
                            return@hookBefore
                        }
                        callback.returnAndSkip(buildFallbackSuccess(input))
                    } catch (t: Throwable) {
                        log("[$TAG] Phase-1 verify fallback failed for $apkPath", t)
                    }
                }
            }

            log("[$TAG] Installed Phase-1 signature fallback (unsafe=${unsafeMethod != null}, verify=${verifyMethod != null})")
        }.onFailure { t ->
            log("[$TAG] Failed to install Phase-1 signature fallback", t)
        }
    }

    /**
     * Hooks `PackageInstallerSession` (in `services.jar`, immune to `MapBootImageMethods`) so any
     * install occurring immediately after `/memfd:/boot-image-methods.art` is mapped triggers
     * synchronous Phase-2 hook installation before signature verification begins.
     */
    private fun installSessionTrigger() {
        runCatching {
            val sessionClazz = findClassIfExists("com.android.server.pm.PackageInstallerSession")
                ?: return
            val targetMethods: List<Method> = sessionClazz.declaredMethods.filter { m ->
                m.name == "getAddedApkLitesLocked" || m.name == "validateApkInstallLocked"
            }
            targetMethods.forEach { method ->
                hookBefore(method) { _ ->
                    if (!installed.get()) {
                        checkAndInstallIfReady("session:${method.name}")
                    }
                }
            }
            log("[$TAG] Installed services.jar trigger on ${targetMethods.size} PackageInstallerSession methods")
        }.onFailure { t ->
            log("[$TAG] Failed to install PackageInstallerSession trigger", t)
        }
    }

    private fun startMapsWatcher() {
        val thread = Thread({
            val deadline = System.currentTimeMillis() + FALLBACK_TIMEOUT_MS
            while (!installed.get()) {
                if (hasBootImageMethodsMapped()) {
                    installBootImageHooksOnce("maps-watcher")
                    return@Thread
                }
                if (System.currentTimeMillis() >= deadline) {
                    installBootImageHooksOnce("timeout-fallback")
                    return@Thread
                }
                try {
                    Thread.sleep(POLL_INTERVAL_MS)
                } catch (_: InterruptedException) {
                    return@Thread
                }
            }
        }, "CorePatch-BootImageWatcher")
        thread.isDaemon = true
        thread.priority = Thread.MIN_PRIORITY
        thread.start()
    }
}
