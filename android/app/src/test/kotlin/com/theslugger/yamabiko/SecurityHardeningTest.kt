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

    @Test
    fun v330FecMinZeroIpNetworkAutoPickAlsoAndAllowHttp3Defaults() {
        // 1. fecMin defaults to 0 and is NOT clamped to 1
        val defNode = NodeConfig(server = "203.0.113.10:15300", password = "pw")
        assertEquals(0, defNode.fecMin)
        val defTun = defNode.toTunnelConfig("00".repeat(32), "10.9.0.42/24")
        assertEquals(0, defTun.fecMin, "fecMin=0 must NOT be clamped to 1")
        assertFalse(defTun.allowHTTP3, "allowHTTP3 must default to false")

        // 2. AppConfig allowHTTP3 defaults to false
        val appCfg = AppConfig()
        assertFalse(appCfg.allowHTTP3)

        // 3. ip=10.9.0.0/24 (host bits == 0) must NOT copy .0/24 verbatim!
        val netNode = NodeConfig.parseImport("tsubasa://pw@203.0.113.10:15300?look=quic&sni=www.cloudflare.com&ip=10.9.0.0/24")
        assertFalse(netNode.tunAddr == "10.9.0.0/24", "Network address 10.9.0.0/24 must never be copied verbatim!")
        if (netNode.tunAddr.isNotEmpty()) {
            val parts = netNode.tunAddr.split("/")
            assertEquals(2, parts.size)
            assertEquals("24", parts[1])
            val lastOctet = parts[0].split(".").last().toInt()
            assertTrue(lastOctet in 2..254, "Auto-picked host octet must be in 2..254, got $lastOctet")
        }

        // Different subnet prefix with zero host bits -> picks valid host in that prefix
        val otherNet = NodeConfig.parseImport("tsubasa://pw@203.0.113.10:15300?obfs=tls&ip=10.77.5.0/24")
        assertTrue(otherNet.tunAddr.startsWith("10.77.5."), "Expected host in 10.77.5.0/24, got ${otherNet.tunAddr}")
        assertFalse(otherNet.tunAddr == "10.77.5.0/24")
        assertFalse(otherNet.tunAddr == "10.77.5.1/24")

        // 4. also= comma-separated extra server addresses round-trip
        val alsoUri = "tsubasa://pw@203.0.113.10:15300?look=quic&sni=www.cloudflare.com&also=203.0.113.11:15300,203.0.113.12#MultiAddr"
        val parsedAlso = NodeConfig.parseImport(alsoUri)
        assertEquals(listOf("203.0.113.11:15300", "203.0.113.12"), parsedAlso.also)
        val tunAlso = parsedAlso.toTunnelConfig("00".repeat(32), "10.9.0.42/24", allowHTTP3 = true)
        assertEquals(listOf("203.0.113.11:15300", "203.0.113.12"), tunAlso.also)
        assertTrue(tunAlso.allowHTTP3)

        val reExported = parsedAlso.shareURI
        assertTrue(reExported.contains("also="), "shareURI must preserve also=")
        val reParsed = NodeConfig.parseImport(reExported)
        assertEquals(parsedAlso.also, reParsed.also)
    }
}
