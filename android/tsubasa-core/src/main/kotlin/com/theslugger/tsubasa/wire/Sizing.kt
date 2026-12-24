// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package com.theslugger.tsubasa.wire

enum class SizingPolicy { AUTO, PAD_UP, SPLIT }

data class DropWindow(val lo: Int = 0, val hi: Int = 0) {
    val isActive: Boolean get() = hi >= lo && hi > 0
}

data class SizingChunk(
    val offset: Int,
    val length: Int,
    val isFrag: Boolean,
    val padTo: Int
)

class SizingException(message: String) : Exception(message)

data class SizingParams(
    var overhead: Int,
    var dataHdr: Int,
    var fragHdr: Int,
    var maxWire: Int,
    var win: DropWindow = DropWindow(),
    var policy: SizingPolicy = SizingPolicy.AUTO
) {
    companion object {
        const val MAX_UDP_PAYLOAD = 65507
    }

    fun wireLength(plaintext: Int): Int = overhead + plaintext

    fun inWindow(wire: Int): Boolean = win.isActive && wire >= win.lo && wire <= win.hi

    fun validate() {
        if (maxWire > MAX_UDP_PAYLOAD) throw SizingException("sizing: MaxWire $maxWire exceeds max IPv4 UDP payload")
        if (maxWire <= overhead + fragHdr) throw SizingException("sizing: MaxWire $maxWire too small")
        if (win.isActive && win.lo <= overhead + fragHdr && win.hi >= maxWire) {
            throw SizingException("sizing: window [${win.lo},${win.hi}] swallows all sizes up to $maxWire")
        }
    }

    fun plan(appLength: Int): List<SizingChunk> {
        if (appLength < 0) throw SizingException("sizing: negative app length")
        val plain = dataHdr + appLength
        val wire = wireLength(plain)
        if (wire <= maxWire && !inWindow(wire)) {
            return listOf(SizingChunk(0, appLength, false, plain))
        }
        val padTargetWire = win.hi + 1
        val canPadUp = win.isActive && padTargetWire <= maxWire

        if (inWindow(wire) && wire <= maxWire) {
            return when (policy) {
                SizingPolicy.SPLIT -> split(appLength)
                SizingPolicy.PAD_UP -> {
                    if (!canPadUp) throw SizingException("sizing: pad-up impossible")
                    listOf(SizingChunk(0, appLength, false, maxOf(plain, padTargetWire - overhead)))
                }
                SizingPolicy.AUTO -> {
                    if (canPadUp) {
                        listOf(SizingChunk(0, appLength, false, maxOf(plain, padTargetWire - overhead)))
                    } else {
                        split(appLength)
                    }
                }
            }
        }
        return split(appLength)
    }

    private fun split(appLength: Int): List<SizingChunk> {
        val target = when {
            win.isActive && win.hi < maxWire -> maxWire
            win.isActive -> win.lo - 1
            else -> maxWire
        }
        val perChunk = target - overhead - fragHdr
        if (perChunk <= 0) throw SizingException("sizing: no legal chunk size")

        val chunks = ArrayList<SizingChunk>()
        var off = 0
        while (off < appLength) {
            val n = minOf(perChunk, appLength - off)
            val plain = fragHdr + n
            chunks.add(SizingChunk(off, n, true, fragPadTo(plain)))
            off += perChunk
        }
        if (chunks.isEmpty()) {
            chunks.add(SizingChunk(0, 0, true, fragPadTo(fragHdr)))
        }
        return chunks
    }

    private fun fragPadTo(plain: Int): Int {
        if (inWindow(wireLength(plain)) && win.hi + 1 <= maxWire) {
            val up = (win.hi + 1) - overhead
            if (up > plain) return up
        }
        return plain
    }
}
