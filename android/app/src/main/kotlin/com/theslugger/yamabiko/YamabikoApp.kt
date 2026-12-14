package com.theslugger.yamabiko

import android.app.Application
import com.theslugger.yamabiko.data.NodeStore
import com.theslugger.yamabiko.data.RootHelper
import com.theslugger.yamabiko.vpn.TunnelRuntime
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

class YamabikoApp : Application() {
    lateinit var store: NodeStore
        private set

    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    override fun onCreate() {
        super.onCreate()
        store = NodeStore(this)
        appScope.launch {
            val rooted = RootHelper.probeRoot()
            TunnelRuntime.setRootAvailable(rooted)
        }
    }
}
