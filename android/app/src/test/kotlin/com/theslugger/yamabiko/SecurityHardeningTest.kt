package com.theslugger.yamabiko

import com.theslugger.yamabiko.data.RootHelper
import com.theslugger.yamabiko.model.AppConfig
import com.theslugger.yamabiko.model.NodeConfig
import org.junit.jupiter.api.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class SecurityHardeningTest {

    @Test
    fun nodeConfigAndAppConfigToStringRedactPassword() {
        val secret = "SuperSecret-Node-Password-2026!"
        val node = NodeConfig(
            id = "node-test-1",
            name = "Osaka-Node",
            server = "203.0.113.20:443",
            password = secret,
            tcpSNI = "cdn.example.com"
        )
        val nodeStr = node.toString()
        assertFalse(nodeStr.contains(secret), "NodeConfig.toString() leaked password!")
        assertTrue(nodeStr.contains("password=***"), "NodeConfig.toString() must redact password as ***")
        assertTrue(nodeStr.contains("Osaka-Node"))

        val appCfg = AppConfig(activeID = node.id, nodes = listOf(node))
        val appStr = appCfg.toString()
        assertFalse(appStr.contains(secret), "AppConfig.toString() leaked nested NodeConfig password!")
        assertTrue(appStr.contains("password=***"))
    }

    @Test
    fun rootHelperPackageNameValidationBlocksShellInjection() {
        assertTrue(RootHelper.isValidPackageName("com.theslugger.yamabiko"))
        assertTrue(RootHelper.isValidPackageName("com.example.app_v2.debug"))

        assertFalse(RootHelper.isValidPackageName(""))
        assertFalse(RootHelper.isValidPackageName("com.foo; id"))
        assertFalse(RootHelper.isValidPackageName("com.foo && rm -rf /"))
        assertFalse(RootHelper.isValidPackageName("com.foo|cat /etc/passwd"))
        assertFalse(RootHelper.isValidPackageName("com.foo$(id)"))
        assertFalse(RootHelper.isValidPackageName("com.foo`id`"))
        assertFalse(RootHelper.isValidPackageName("com.foo\nid"))
        assertFalse(RootHelper.isValidPackageName("com.foo/bar"))
        assertFalse(RootHelper.isValidPackageName("com.foo'bar"))
        assertFalse(RootHelper.isValidPackageName("com.foo\"bar"))
        assertFalse(RootHelper.isValidPackageName("a".repeat(257)))
    }
}
