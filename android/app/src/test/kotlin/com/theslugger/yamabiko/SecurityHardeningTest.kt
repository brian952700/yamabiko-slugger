package com.theslugger.yamabiko

import com.theslugger.yamabiko.data.RootHelper
import com.theslugger.yamabiko.model.AppConfig
import com.theslugger.yamabiko.model.NodeConfig
import org.junit.jupiter.api.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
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
            tcpSNI = "cdn.example.com",
            look = "quic",
            lookName = "www.cloudflare.com"
        )
        val nodeStr = node.toString()
        assertFalse(nodeStr.contains(secret), "NodeConfig.toString() leaked password!")
        assertTrue(nodeStr.contains("password=***"), "NodeConfig.toString() must redact password as ***")
        assertTrue(nodeStr.contains("Osaka-Node"))

        val tunCfg = node.toTunnelConfig("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "10.9.0.42/24")
        val tunStr = tunCfg.toString()
        assertFalse(tunStr.contains("0123456789abcdef"), "TunnelConfig.toString() leaked pskHex!")
        assertTrue(tunStr.contains("pskHex=***"))

        val appCfg = AppConfig(activeID = node.id, nodes = listOf(node))
        val appStr = appCfg.toString()
        assertFalse(appStr.contains(secret), "AppConfig.toString() leaked nested NodeConfig password!")
        assertTrue(appStr.contains("password=***"))
    }

    @Test
    fun nodeConfigUriRoundTripLookIpObfsAndFakeTcpFallback() {
        // 1. Legacy obfs=quic|dtls|tls|none backward compatibility
        for (mode in listOf("quic", "dtls", "tls", "none")) {
            val uri = "tsubasa://my%2Bpass@203.0.113.10:15300?obfs=$mode&hop=15000-15999&sni=cdn.example.com#Tokyo%20Node"
            val parsed = NodeConfig.parseImport(uri)
            assertEquals("Tokyo Node", parsed.name)
            assertEquals("203.0.113.10:15300", parsed.server)
            assertEquals("my+pass", parsed.password)
            assertEquals("", parsed.look)
            assertTrue(parsed.obfsEnabled)
            assertEquals(mode, parsed.obfsPrefix)
            assertEquals("15000-15999", parsed.portHop)
            assertEquals("cdn.example.com", parsed.tcpSNI)
            assertTrue(parsed.pqEnabled)

            val reParsed = NodeConfig.parseImport(parsed.shareURI)
            assertEquals(parsed.server, reParsed.server)
            assertEquals(parsed.password, reParsed.password)
            assertEquals(parsed.obfsPrefix, reParsed.obfsPrefix)
            assertEquals(parsed.look, reParsed.look)
        }

        // 2. Chrome 158 `-look quic` URI round-trip (omits obfs=, enforces obfsEnabled=false, pqEnabled=true)
        val lookQuicUri = "tsubasa://s3cr3t@198.51.100.2:15300?look=quic&sni=www.cloudflare.com&hop=15000-15999#Chrome-Node"
        val lookQuic = NodeConfig.parseImport(lookQuicUri)
        assertEquals("quic", lookQuic.look)
        assertEquals("www.cloudflare.com", lookQuic.lookName)
        assertFalse(lookQuic.obfsEnabled)
        assertTrue(lookQuic.pqEnabled)
        assertEquals("15000-15999", lookQuic.portHop)
        val exported = lookQuic.shareURI
        assertTrue(exported.contains("look=quic"))
        assertTrue(exported.contains("sni=www.cloudflare.com"))
        assertFalse(exported.contains("obfs="), "look=quic shareURI must omit legacy obfs=")
        val lookQuicRound = NodeConfig.parseImport(exported)
        assertEquals("quic", lookQuicRound.look)
        assertEquals("www.cloudflare.com", lookQuicRound.lookName)

        // 3. Upstream `tsubasa-tun -link` with `ip=` alias for `tun=` and no `hop=`
        val upstreamUri = "tsubasa://uppass@198.51.100.3:15300?look=quic&sni=www.google.com&ip=10.9.0.2/24"
        val upstream = NodeConfig.parseImport(upstreamUri)
        assertEquals("10.9.0.2/24", upstream.tunAddr)
        assertEquals("", upstream.portHop, "Upstream -link without hop= must not inject default hop range")
        assertEquals("quic", upstream.look)
        assertEquals("www.google.com", upstream.lookName)

        // 4. Reject `look=quic` or `look=tls` without `sni=`
        assertFailsWith<IllegalArgumentException> {
            NodeConfig.parseImport("tsubasa://pw@198.51.100.3:15300?look=quic")
        }
        assertFailsWith<IllegalArgumentException> {
            NodeConfig.parseImport("tsubasa://pw@198.51.100.3:15300?look=tls&transport=tcp")
        }

        // 5. `faketcp=` & `transport=faketcp` graceful fallback on non-root Android
        val ftNode = NodeConfig.parseImport("tsubasa://pw@198.51.100.5:15300?look=tls&sni=www.cloudflare.com&transport=faketcp&faketcp=15301")
        assertEquals("15301", ftNode.fakeTCPPort)
        assertTrue(ftNode.usesFakeTCPFallbackOnAndroid)
        val ftTun = ftNode.toTunnelConfig("00".repeat(32), "10.9.0.42/24")
        assertEquals("tcp", ftTun.transport, "faketcp on non-root Android must gracefully fall back to tcp (-look tls)")
        assertEquals("tls", ftTun.look)
        assertEquals("www.cloudflare.com", ftTun.lookName)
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
