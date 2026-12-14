package com.theslugger.tsubasa.link

import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import kotlin.math.exp

/**
 * Per-path RTT, delivery rate, queueing delay, and egress loss estimator,
 * O(1) 4096-slot ring buffer matching Swift `PathEstimator`.
 */
internal class PathEstimator(private val minLossPackets: Double = 20.0) {
    companion object {
        private const val LOSS_TAU_SECONDS = 15.0
        private const val RING_SIZE = 4096
        private const val RING_MASK = (RING_SIZE - 1).toLong()
        private const val RTT_WINDOW_NANOS = 10_000_000_000L
        private const val BW_WINDOW_NANOS = 10_000_000_000L
    }

    data class AckReport(
        val ctr: Long,
        val number: Long,
        val packets: Long,
        val bytes: Long,
        val recvAtMicros: Long,
        val holdMicros: Long
    )

    private class SendSlot {
        var valid = false
        var ctr = 0L
        var atNanos = 0L
        var bytes = 0
    }

    private val lock = ReentrantLock()
    private val ring = Array(RING_SIZE) { SendSlot() }
    private var minRTTSeconds = 0.0
    private var minRTTAtNanos = 0L
    private var lastRTTSeconds = 0.0
    private var btlBwBytesPerSec = 0.0
    private var btlBwAtNanos = 0L
    private var epochNanos = 0L
    private var hasEpoch = false
    private var lastAck: AckReport? = null
    private var lossSent = 0.0
    private var lossRecv = 0.0
    private var lossAtNanos = 0L
    private var hasLossAt = false

    fun onSend(ctr: Long, bytes: Int, nowNanos: Long = System.nanoTime()) {
        val idx = (ctr and RING_MASK).toInt()
        lock.withLock {
            if (!hasEpoch) {
                epochNanos = nowNanos
                hasEpoch = true
            }
            val slot = ring[idx]
            slot.valid = true
            slot.ctr = ctr
            slot.atNanos = nowNanos
            slot.bytes = bytes
        }
    }

    fun onAck(a: AckReport, nowNanos: Long = System.nanoTime()): Double {
        val idx = (a.ctr and RING_MASK).toInt()
        return lock.withLock {
            var rttOut = 0.0
            val slot = ring[idx]
            if (slot.valid && slot.ctr == a.ctr) {
                slot.valid = false
                val elapsed = (nowNanos - slot.atNanos) * 1e-9
                if (elapsed >= 0.0) {
                    val hold = a.holdMicros / 1_000_000.0
                    val rtt = maxOf(elapsed - hold, 0.000_001)
                    rttOut = rtt
                    lastRTTSeconds = rtt
                    if (minRTTSeconds == 0.0 || rtt < minRTTSeconds || (nowNanos - minRTTAtNanos) > RTT_WINDOW_NANOS) {
                        minRTTSeconds = rtt
                        minRTTAtNanos = nowNanos
                    }
                }
            }

            val last = lastAck
            if (last != null) {
                if (a.bytes < last.bytes || a.packets < last.packets || a.number < last.number) {
                    return rttOut
                }
                val dt = (a.recvAtMicros - last.recvAtMicros) / 1_000_000.0
                val db = (a.bytes - last.bytes).toDouble()
                if (dt > 0.0 && db > 0.0) {
                    val rate = db / dt
                    if (rate > btlBwBytesPerSec || (nowNanos - btlBwAtNanos) > BW_WINDOW_NANOS) {
                        btlBwBytesPerSec = rate
                        btlBwAtNanos = nowNanos
                    }
                }
                if (a.number > last.number) {
                    val sentDelta = (a.number - last.number).toDouble()
                    decayLoss(nowNanos)
                    lossSent += sentDelta
                    lossRecv += (a.packets - last.packets).toDouble()
                }
            } else {
                decayLoss(nowNanos)
            }

            lastAck = a
            rttOut
        }
    }

    private fun decayLoss(nowNanos: Long) {
        if (hasLossAt) {
            val dt = maxOf(0.0, (nowNanos - lossAtNanos) * 1e-9)
            val decay = exp(-dt / LOSS_TAU_SECONDS)
            lossSent *= decay
            lossRecv *= decay
        }
        lossAtNanos = nowNanos
        hasLossAt = true
    }

    fun skipOutage() = lock.withLock { lastAck = null }

    fun loss(): Pair<Double, Boolean> = lock.withLock {
        if (lossSent < minLossPackets) return 0.0 to false
        val l = minOf(1.0, maxOf(0.0, 1.0 - lossRecv / lossSent))
        l to true
    }

    fun lossSamples(): Double = lock.withLock { lossSent }
    fun minRTTSeconds(): Double = lock.withLock { minRTTSeconds }
    fun lastRTTSeconds(): Double = lock.withLock { lastRTTSeconds }
    fun btlBwBytesPerSec(): Double = lock.withLock { btlBwBytesPerSec }
}
