// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.routing

/**
 * Layer-3 link-only outbound packet filter (`linkOnly`), ported from upstream
 * `yamabiko/internal/yamabiko/main.go`.
 *
 * Drops link-local/multicast/broadcast chatter that cannot be answered beyond the TUN link
 * and would otherwise wake idle sessions on mobile devices:
 * - IPv4 multicast (`224.0.0.0/4`, `dst[0] >= 224`, also catches `240.0.0.0/4` & `255.255.255.255`)
 * - IPv4 TUN subnet broadcast (e.g., `10.9.0.255` for `10.9.0.42/24`) when prefixLen <= 30
 * - IPv6 multicast (`ff00::/8`) and link-local (`fe80::/10`)
 */
class LinkOnlyFilter(
    tunPrefix: String
) {
    private val hasSubnetBroadcast: Boolean
    private val subnetBroadcast: Long

    init {
        val parts = tunPrefix.trim().split("/")
        val ip = parts.firstOrNull()?.let { SplitRules.parseIPv4HostOrder(it.trim()) }
        val bits = parts.getOrNull(1)?.trim()?.toIntOrNull()
        if (ip != null && bits != null && bits in 1..30) {
            val hostMask = if (bits == 0) 0xFFFF_FFFFL else (1L shl (32 - bits)) - 1L
            subnetBroadcast = (ip or hostMask) and 0xFFFF_FFFFL
            hasSubnetBroadcast = true
        } else {
            subnetBroadcast = 0L
            hasSubnetBroadcast = false
        }
    }

    /** Returns `true` if `pkt` should be forwarded, `false` if it is link-only chatter to drop. */
    fun allowOutbound(pkt: ByteArray, length: Int = pkt.size): Boolean {
        if (length <= 0) return false
        val version = (pkt[0].toInt() ushr 4) and 0x0F
        return when (version) {
            4 -> {
                if (length < 20) return true
                val firstOctet = pkt[16].toInt() and 0xFF
                if (firstOctet >= 224) return false
                if (hasSubnetBroadcast) {
                    val dst = ((pkt[16].toLong() and 0xFFL) shl 24) or
                        ((pkt[17].toLong() and 0xFFL) shl 16) or
                        ((pkt[18].toLong() and 0xFFL) shl 8) or
                        (pkt[19].toLong() and 0xFFL)
                    if (dst == subnetBroadcast) return false
                }
                true
            }
            6 -> {
                if (length < 40) return true
                val d0 = pkt[24].toInt() and 0xFF
                val d1 = pkt[25].toInt() and 0xFF
                d0 != 0xFF && !(d0 == 0xFE && (d1 and 0xC0) == 0x80)
            }
            else -> true
        }
    }
}
