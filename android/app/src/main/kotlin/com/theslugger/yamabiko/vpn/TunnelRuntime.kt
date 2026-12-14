package com.theslugger.yamabiko.vpn

import com.theslugger.tsubasa.transport.LogsSnapshot
import com.theslugger.tsubasa.transport.TelemetrySnapshot
import com.theslugger.yamabiko.model.ScorecardSample
import com.theslugger.yamabiko.model.ScorecardSummary
import com.theslugger.yamabiko.model.ThroughputPoint
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

enum class VpnState(val label: String) {
    DISCONNECTED("未连接"),
    CONNECTING("连接中…"),
    CONNECTED("已连接"),
    DISCONNECTING("断开中…")
}

data class RuntimeUiState(
    val vpnState: VpnState = VpnState.DISCONNECTED,
    val telemetry: TelemetrySnapshot = TelemetrySnapshot(),
    val scorecard: ScorecardSummary = ScorecardSummary(),
    val throughput: List<ThroughputPoint> = emptyList(),
    val currentDownMbps: Double = 0.0,
    val currentUpMbps: Double = 0.0,
    val logs: LogsSnapshot = LogsSnapshot(),
    val lastError: String? = null,
    val rootAvailable: Boolean = false
)

/** Process-wide live tunnel state shared between `YamabikoVpnService`, `YamabikoTileService`, and Compose UI. */
object TunnelRuntime {
    private val _state = MutableStateFlow(RuntimeUiState())
    val state: StateFlow<RuntimeUiState> = _state.asStateFlow()

    private val samples = ArrayDeque<ScorecardSample>()
    private val points = ArrayDeque<ThroughputPoint>()
    private var prevBytesDown = 0L
    private var prevBytesUp = 0L
    private var prevSampleMs = 0L

    fun setRootAvailable(avail: Boolean) {
        _state.value = _state.value.copy(rootAvailable = avail)
    }

    fun setError(msg: String?) {
        _state.value = _state.value.copy(lastError = msg)
    }

    fun onStateChanged(newState: VpnState, error: String? = null) {
        if (newState == VpnState.DISCONNECTED) {
            synchronized(this) {
                samples.clear()
                points.clear()
                prevBytesDown = 0L
                prevBytesUp = 0L
                prevSampleMs = 0L
            }
            _state.value = _state.value.copy(
                vpnState = VpnState.DISCONNECTED,
                telemetry = TelemetrySnapshot(),
                scorecard = ScorecardSummary(),
                throughput = emptyList(),
                currentDownMbps = 0.0,
                currentUpMbps = 0.0,
                lastError = error ?: _state.value.lastError
            )
        } else {
            _state.value = _state.value.copy(
                vpnState = newState,
                lastError = if (newState == VpnState.CONNECTING || newState == VpnState.CONNECTED) null else error
            )
        }
    }

    fun onTelemetryTick(snap: TelemetrySnapshot, logs: LogsSnapshot) {
        val now = System.currentTimeMillis()
        val summary: ScorecardSummary
        val tpList: List<ThroughputPoint>
        var downMbps = 0.0
        var upMbps = 0.0

        synchronized(this) {
            if (snap.running) {
                samples.addLast(
                    ScorecardSample(
                        timestampMs = now,
                        rttMs = snap.stats.rttMs,
                        minRttMs = snap.stats.minRttMs,
                        lossRatio = snap.stats.lossPct / 100.0,
                        delivered = snap.stats.delivered,
                        recovered = snap.stats.recovered
                    )
                )
                while (samples.isNotEmpty() && now - samples.first().timestampMs > 60_000L) {
                    samples.removeFirst()
                }

                if (prevSampleMs > 0L && now > prevSampleMs) {
                    val dt = (now - prevSampleMs) / 1000.0
                    val dDown = maxOf(0L, snap.stats.bytesDown - prevBytesDown)
                    val dUp = maxOf(0L, snap.stats.bytesUp - prevBytesUp)
                    downMbps = (dDown * 8.0) / (dt * 1_000_000.0)
                    upMbps = (dUp * 8.0) / (dt * 1_000_000.0)
                    points.addLast(ThroughputPoint(now, downMbps, upMbps))
                    while (points.size > 60) points.removeFirst()
                }
                prevBytesDown = snap.stats.bytesDown
                prevBytesUp = snap.stats.bytesUp
                prevSampleMs = now
            }
            summary = if (samples.isEmpty()) ScorecardSummary() else ScorecardSummary.compute(samples.toList())
            tpList = points.toList()
        }

        _state.value = _state.value.copy(
            vpnState = if (snap.running) VpnState.CONNECTED else _state.value.vpnState,
            telemetry = snap,
            scorecard = summary,
            throughput = tpList,
            currentDownMbps = downMbps,
            currentUpMbps = upMbps,
            logs = logs
        )
    }

    fun clearLogsUi() {
        _state.value = _state.value.copy(logs = LogsSnapshot())
    }
}
