package com.theslugger.yamabiko.vpn

import android.content.ComponentName
import android.content.Context
import android.net.VpnService
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.theslugger.yamabiko.YamabikoApp
import com.theslugger.yamabiko.data.CommonBypassApps
import com.theslugger.yamabiko.data.RootHelper
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/** Android Quick Settings Tile for 1-tap Yamabiko VPN toggle from the notification shade. */
class YamabikoTileService : TileService() {
    companion object {
        fun requestTileRefresh(context: Context) {
            try {
                requestListeningState(context, ComponentName(context, YamabikoTileService::class.java))
            } catch (_: Exception) {}
        }
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)

    override fun onStartListening() {
        super.onStartListening()
        syncTile()
    }

    override fun onClick() {
        super.onClick()
        val cur = TunnelRuntime.state.value.vpnState
        if (cur == VpnState.CONNECTED || cur == VpnState.CONNECTING) {
            YamabikoVpnService.stop(this)
            syncTile()
            return
        }

        val app = application as? YamabikoApp ?: return
        val cfg = app.store.config.value
        val node = cfg.activeNode ?: return

        scope.launch {
            if (VpnService.prepare(this@YamabikoTileService) != null) {
                RootHelper.grantVpnConsentSilently(packageName)
            }
            if (VpnService.prepare(this@YamabikoTileService) != null) {
                return@launch
            }
            val pskHex = app.store.deriveOrGetPskHex(node.password)
            YamabikoVpnService.start(
                this@YamabikoTileService,
                node.toTunnelConfig(pskHex, cfg.deviceTunAddr, cfg.routingPolicy, cfg.allowHTTP3),
                cfg.effectiveBypassPackages(CommonBypassApps.packages)
            )
            syncTile()
        }
    }

    private fun syncTile() {
        val tile = qsTile ?: return
        val st = TunnelRuntime.state.value
        val activeName = (application as? YamabikoApp)?.store?.config?.value?.activeNode?.name
        tile.label = "Yamabiko"
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.Q) {
            tile.subtitle = when (st.vpnState) {
                VpnState.CONNECTED -> activeName ?: "已连接"
                VpnState.CONNECTING -> "连接中…"
                else -> "未连接"
            }
        }
        tile.state = when (st.vpnState) {
            VpnState.CONNECTED -> Tile.STATE_ACTIVE
            VpnState.CONNECTING -> Tile.STATE_ACTIVE
            else -> if (activeName == null) Tile.STATE_UNAVAILABLE else Tile.STATE_INACTIVE
        }
        tile.updateTile()
    }
}
