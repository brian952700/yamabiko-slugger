package com.theslugger.yamabiko.data

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.concurrent.TimeUnit

/**
 * Optional Root helper for rooted Android devices (Magisk / KernelSU / APatch).
 * Standard non-rooted Android devices transparently fall back to normal `VpnService.prepare()`.
 */
object RootHelper {
    private val PACKAGE_NAME_REGEX = Regex("^[a-zA-Z0-9._]+$")

    @Volatile
    var isRootAvailable: Boolean = false
        private set

    internal fun isValidPackageName(packageName: String): Boolean =
        packageName.isNotEmpty() && packageName.length <= 256 && PACKAGE_NAME_REGEX.matches(packageName)

    suspend fun probeRoot(): Boolean = withContext(Dispatchers.IO) {
        val ok = runSu("id")?.contains("uid=0") == true
        isRootAvailable = ok
        ok
    }

    /**
     * Silently grants `ACTIVATE_VPN` via `appops` on rooted devices so Yamabiko can start
     * its VpnService (including from Quick Settings Tile) without a system confirmation dialog.
     */
    suspend fun grantVpnConsentSilently(packageName: String): Boolean = withContext(Dispatchers.IO) {
        if (!isValidPackageName(packageName)) return@withContext false
        if (!isRootAvailable && !probeRoot()) return@withContext false
        val out = runSu("cmd appops set $packageName ACTIVATE_VPN allow && echo OK")
        out?.contains("OK") == true
    }

    private fun runSu(command: String): String? {
        return try {
            val proc = ProcessBuilder("su", "-c", command)
                .redirectErrorStream(true)
                .start()
            val finished = proc.waitFor(3, TimeUnit.SECONDS)
            if (!finished) {
                proc.destroyForcibly()
                return null
            }
            if (proc.exitValue() != 0) return null
            proc.inputStream.bufferedReader().readText()
        } catch (_: Exception) {
            null
        }
    }
}
