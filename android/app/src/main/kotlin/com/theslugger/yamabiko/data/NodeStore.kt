package com.theslugger.yamabiko.data

import android.content.Context
import com.theslugger.tsubasa.crypto.Argon2id
import com.theslugger.yamabiko.model.AppConfig
import com.theslugger.yamabiko.model.AppearancePreference
import com.theslugger.yamabiko.model.NodeConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.util.concurrent.ConcurrentHashMap

/**
 * Local JSON configuration store (`filesDir/config.json`) compatible with Yamabiko iOS & macOS,
 * plus in-memory Argon2id PSK cache so reconnecting does not recompute the 64 MiB KDF.
 */
class NodeStore(context: Context) {
    private val json = Json {
        prettyPrint = true
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    private val configFile = File(context.filesDir, "config.json")
    private val pskCache = ConcurrentHashMap<String, String>()

    private val _config = MutableStateFlow(loadOrInit())
    val config: StateFlow<AppConfig> = _config.asStateFlow()

    private fun loadOrInit(): AppConfig {
        if (configFile.exists()) {
            try {
                val parsed = json.decodeFromString<AppConfig>(configFile.readText(Charsets.UTF_8))
                val fixed = if (parsed.deviceTunAddr.isBlank()) {
                    parsed.copy(deviceTunAddr = AppConfig.generateDeviceTunAddr())
                } else parsed
                return fixed
            } catch (_: Exception) {}
        }
        val initial = AppConfig()
        persist(initial)
        return initial
    }

    fun reload() {
        _config.value = loadOrInit()
    }

    private fun persist(cfg: AppConfig) {
        try {
            val tmp = File(configFile.parentFile, "config.json.tmp")
            tmp.writeText(json.encodeToString(cfg), Charsets.UTF_8)
            if (!tmp.renameTo(configFile)) {
                configFile.writeText(json.encodeToString(cfg), Charsets.UTF_8)
                tmp.delete()
            }
        } catch (_: Exception) {}
    }

    private fun update(transform: (AppConfig) -> AppConfig) {
        val next = transform(_config.value)
        _config.value = next
        persist(next)
    }

    fun upsertNode(node: NodeConfig, selectAsActive: Boolean = true) {
        update { cfg ->
            val list = cfg.nodes.toMutableList()
            val idx = list.indexOfFirst { it.id == node.id }
            if (idx >= 0) list[idx] = node else list.add(node)
            val newActive = if (selectAsActive || cfg.activeID.isEmpty()) node.id else cfg.activeID
            cfg.copy(nodes = list, activeID = newActive)
        }
    }

    fun deleteNode(id: String) {
        update { cfg ->
            val list = cfg.nodes.filterNot { it.id == id }
            val newActive = if (cfg.activeID == id) list.firstOrNull()?.id.orEmpty() else cfg.activeID
            cfg.copy(nodes = list, activeID = newActive)
        }
    }

    fun selectNode(id: String) {
        update { cfg ->
            if (cfg.nodes.any { it.id == id }) cfg.copy(activeID = id) else cfg
        }
    }

    fun setThemeLine(lineIndex: Int) {
        update { cfg -> cfg.copy(look = cfg.look.copy(line = lineIndex)) }
    }

    fun setAppearance(pref: AppearancePreference) {
        update { cfg -> cfg.copy(look = cfg.look.copy(appearance = pref)) }
    }

    suspend fun deriveOrGetPskHex(password: String): String {
        pskCache[password]?.let { return it }
        val derived = withContext(Dispatchers.Default) {
            Argon2id.derivePSKHex(password)
        }
        pskCache[password] = derived
        return derived
    }
}
