package org.lsposed.corepatch.hook

import android.content.Context
import org.lsposed.corepatch.Config
import org.lsposed.corepatch.XposedHelper.deoptimizeMethods
import org.lsposed.corepatch.XposedHelper.findClassIfExists
import org.lsposed.corepatch.XposedHelper.hookBefore

object PackageManagerServiceImplHook : BaseHook() {
    override val name = "PackageManagerServiceImplHook"

    override fun hook() {
        val packageManagerServiceImplClazz =
            findClassIfExists("com.android.server.pm.PackageManagerServiceImpl") ?: return

        deoptimizeMethods(
            packageManagerServiceImplClazz,
            "assertValidApkAndInstaller",
            "checkInstallRestriction",
        )

        packageManagerServiceImplClazz.declaredMethods
            .firstOrNull { m ->
                m.name == "verifyInstallFromShell" &&
                    m.parameterTypes.contentEquals(
                        arrayOf(Context::class.java, Int::class.javaPrimitiveType, String::class.java)
                    )
            }
            ?.let { verifyInstallFromShellMethod ->
                hookBefore(verifyInstallFromShellMethod) { callback ->
                    if (Config.isDisableHyperOsAdbInstallRestrictionsEnabled()) {
                        callback.returnAndSkip(null)
                    }
                }
            }

        // HyperOS release-ROM check enforces hardcoded SHA-256 certs on protected preloaded apps & WebView
        packageManagerServiceImplClazz.declaredMethods
            .filter { m -> m.name == "verifyPackageForRelease" && m.returnType == Void.TYPE }
            .forEach { method ->
                hookBefore(method) { callback ->
                    if (Config.isBypassVerificationEnabled() || Config.isBypassDigestEnabled()) {
                        callback.returnAndSkip(null)
                    }
                }
            }

        // HyperOS isolation check blocks non-system installers from updating modified system apps
        packageManagerServiceImplClazz.declaredMethods
            .filter { m -> m.name == "verifyIsolationViolation" && m.returnType == Void.TYPE }
            .forEach { method ->
                hookBefore(method) { callback ->
                    if (Config.isBypassVerificationEnabled() ||
                        Config.isDisableHyperOsAdbInstallRestrictionsEnabled()
                    ) {
                        callback.returnAndSkip(null)
                    }
                }
            }
    }
}
