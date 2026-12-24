// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.mimic

/**
 * Common wire-shaping abstraction adopted by both legacy 17-byte [com.theslugger.tsubasa.obfs.Obfuscator]
 * and Chrome 158 QUIC short-header [MimicDataShaper] (9-byte client / 1-byte server).
 */
interface WireShaper {
    /** Exact bytes added by [wrap] on outbound datagrams from this endpoint. */
    val overhead: Int

    /** Wraps a sealed session packet for wire transmission. */
    fun wrap(pkt: ByteArray): ByteArray

    /** Unwraps a wire datagram into the inner sealed session packet, or `null` if not ours. */
    fun unwrap(pkt: ByteArray, offset: Int = 0, length: Int = pkt.size - offset): ByteArray?
}
