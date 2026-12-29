package dev.superv.app.data

import android.content.Context
import android.content.SharedPreferences
import dev.superv.app.core.model.ConnectivityProbeResult
import dev.superv.app.core.model.ProxyNode
import dev.superv.app.core.model.SubscriptionProfile
import dev.superv.app.core.model.TrafficEvent
import dev.superv.app.core.model.TunnelTrafficMetrics
import dev.superv.app.core.model.VpnStatus
import dev.superv.app.core.parser.SubscriptionParser
import dev.superv.app.core.rules.RoutingMode
import dev.superv.app.core.rules.RoutingRule
import dev.superv.app.core.rules.RuleAction
import dev.superv.app.core.rules.RuleDecision
import dev.superv.app.core.rules.RuleEngine
import dev.superv.app.core.rules.RuleKind
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URL
import java.util.Base64
import java.util.UUID

/**
 * Process-wide singleton repository shared between Compose UI, SuperVVpnService, and QuickSettings Tile.
 */
object SuperVStore {
    const val LOCAL_HTTP_PORT = 18888
    const val LOCAL_SOCKS_PORT = 18889

    private const val PREFS_NAME = "superv_store_v1"
    private const val KEY_SUBSCRIPTIONS = "subscriptions_json"
    private const val KEY_ACTIVE_SUB_ID = "active_sub_id"
    private const val KEY_SELECTED_NODE_ID = "selected_node_id"
    private const val KEY_ROUTING_MODE = "routing_mode"
    private const val KEY_CUSTOM_RULES = "custom_rules_text"
    private const val KEY_SUB_RULES = "sub_rules_json"
    private const val KEY_TRAFFIC_ENABLED = "traffic_enabled"
    private const val KEY_AUTO_REFRESH = "auto_refresh"

    @Volatile
    private var prefs: SharedPreferences? = null

    val ruleEngine = RuleEngine()

    private val _status = MutableStateFlow(VpnStatus.DISCONNECTED)
    val status: StateFlow<VpnStatus> = _status.asStateFlow()

    private val _connectedSinceMs = MutableStateFlow<Long?>(null)
    val connectedSinceMs: StateFlow<Long?> = _connectedSinceMs.asStateFlow()

    private val _subscriptions = MutableStateFlow<List<SubscriptionProfile>>(emptyList())
    val subscriptions: StateFlow<List<SubscriptionProfile>> = _subscriptions.asStateFlow()

    private val _activeSubscriptionId = MutableStateFlow<String?>(null)
    val activeSubscriptionId: StateFlow<String?> = _activeSubscriptionId.asStateFlow()

    private val _nodes = MutableStateFlow<List<ProxyNode>>(emptyList())
    val nodes: StateFlow<List<ProxyNode>> = _nodes.asStateFlow()

    private val _selectedNodeId = MutableStateFlow<String?>(null)
    val selectedNodeId: StateFlow<String?> = _selectedNodeId.asStateFlow()

    private val _routingMode = MutableStateFlow(RoutingMode.RULE)
    val routingMode: StateFlow<RoutingMode> = _routingMode.asStateFlow()

    private val _customRulesText = MutableStateFlow("")
    val customRulesText: StateFlow<String> = _customRulesText.asStateFlow()

    private val _subscriptionRules = MutableStateFlow<List<RoutingRule>>(emptyList())
    val subscriptionRules: StateFlow<List<RoutingRule>> = _subscriptionRules.asStateFlow()

    private val _nodeLatencies = MutableStateFlow<Map<String, Int>>(emptyMap())
    val nodeLatencies: StateFlow<Map<String, Int>> = _nodeLatencies.asStateFlow()

    private val _isTestingLatencies = MutableStateFlow(false)
    val isTestingLatencies: StateFlow<Boolean> = _isTestingLatencies.asStateFlow()

    private val _isLoadingSubscription = MutableStateFlow(false)
    val isLoadingSubscription: StateFlow<Boolean> = _isLoadingSubscription.asStateFlow()

    private val _isProbingConnectivity = MutableStateFlow(false)
    val isProbingConnectivity: StateFlow<Boolean> = _isProbingConnectivity.asStateFlow()

    private val _connectivityResults = MutableStateFlow<List<ConnectivityProbeResult>>(emptyList())
    val connectivityResults: StateFlow<List<ConnectivityProbeResult>> = _connectivityResults.asStateFlow()

    private val _connectivityStatusText = MutableStateFlow("")
    val connectivityStatusText: StateFlow<String> = _connectivityStatusText.asStateFlow()

    private val _traffic = MutableStateFlow<List<TrafficEvent>>(emptyList())
    val traffic: StateFlow<List<TrafficEvent>> = _traffic.asStateFlow()

    private val _metrics = MutableStateFlow<TunnelTrafficMetrics?>(null)
    val metrics: StateFlow<TunnelTrafficMetrics?> = _metrics.asStateFlow()

    private val _trafficInterceptEnabled = MutableStateFlow(true)
    val trafficInterceptEnabled: StateFlow<Boolean> = _trafficInterceptEnabled.asStateFlow()

    private val _autoRefreshTraffic = MutableStateFlow(true)
    val autoRefreshTraffic: StateFlow<Boolean> = _autoRefreshTraffic.asStateFlow()

    private val _lastError = MutableStateFlow<String?>(null)
    val lastError: StateFlow<String?> = _lastError.asStateFlow()

    private val _toastMessage = MutableStateFlow<String?>(null)
    val toastMessage: StateFlow<String?> = _toastMessage.asStateFlow()

    private val trafficLock = Any()
    private val trafficMap = LinkedHashMap<String, TrafficEvent>(256)

    @Volatile
    var onHotNodeSwitch: ((ProxyNode) -> Unit)? = null

    fun init(context: Context) {
        if (prefs != null) return
        val sp = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs = sp

        val loadedSubs = decodeSubscriptions(sp.getString(KEY_SUBSCRIPTIONS, null)).ifEmpty {
            listOf(SubscriptionProfile(id = "default-sub", name = "默认订阅", url = ""))
        }
        _subscriptions.value = loadedSubs

        val savedActiveId = sp.getString(KEY_ACTIVE_SUB_ID, null)
        val activeId = loadedSubs.firstOrNull { it.id == savedActiveId }?.id ?: loadedSubs.first().id
        _activeSubscriptionId.value = activeId

        val activeNodes = loadedSubs.firstOrNull { it.id == activeId }?.nodes.orEmpty()
        _nodes.value = activeNodes
        val savedNode = sp.getString(KEY_SELECTED_NODE_ID, null)
        _selectedNodeId.value = activeNodes.firstOrNull { it.id == savedNode }?.id ?: activeNodes.firstOrNull()?.id

        val mode = RoutingMode.fromRaw(sp.getString(KEY_ROUTING_MODE, RoutingMode.RULE.rawValue))
        _routingMode.value = mode
        val custom = sp.getString(KEY_CUSTOM_RULES, "") ?: ""
        _customRulesText.value = custom
        val subRules = decodeRules(sp.getString(KEY_SUB_RULES, null))
        _subscriptionRules.value = subRules
        ruleEngine.update(subscriptionRules = subRules, customRules = RuleEngine.parseCustomRules(custom), mode = mode)

        _trafficInterceptEnabled.value = sp.getBoolean(KEY_TRAFFIC_ENABLED, true)
        _autoRefreshTraffic.value = sp.getBoolean(KEY_AUTO_REFRESH, true)
    }

    val selectedNode: ProxyNode?
        get() = _nodes.value.firstOrNull { it.id == _selectedNodeId.value }

    val activeSubscription: SubscriptionProfile?
        get() = _subscriptions.value.firstOrNull { it.id == _activeSubscriptionId.value }

    val localProxyExportCommand: String
        get() = "export http_proxy=http://127.0.0.1:$LOCAL_HTTP_PORT https_proxy=http://127.0.0.1:$LOCAL_HTTP_PORT all_proxy=socks5://127.0.0.1:$LOCAL_SOCKS_PORT"

    fun updateVpnStatus(newStatus: VpnStatus) {
        _status.value = newStatus
        if (newStatus == VpnStatus.CONNECTED) {
            if (_connectedSinceMs.value == null) _connectedSinceMs.value = System.currentTimeMillis()
        } else if (newStatus == VpnStatus.DISCONNECTED) {
            _connectedSinceMs.value = null
            _metrics.value = null
            _connectivityResults.value = emptyList()
            _connectivityStatusText.value = ""
        }
    }

    fun updateMetrics(newMetrics: TunnelTrafficMetrics?) {
        _metrics.value = newMetrics
    }

    fun appendTraffic(event: TrafficEvent) {
        if (!_trafficInterceptEnabled.value && event.method != "TUNNEL") return
        synchronized(trafficLock) {
            trafficMap[event.id] = event
            while (trafficMap.size > 200) {
                val eldestKey = trafficMap.keys.firstOrNull() ?: break
                trafficMap.remove(eldestKey)
            }
            _traffic.value = trafficMap.values.toList().asReversed()
        }
    }

    fun clearTraffic() {
        synchronized(trafficLock) {
            trafficMap.clear()
            _traffic.value = emptyList()
        }
    }

    fun showToast(msg: String?) {
        _toastMessage.value = msg
    }

    fun clearError() {
        _lastError.value = null
    }

    fun setError(msg: String?) {
        _lastError.value = msg
    }

    fun selectNode(nodeId: String) {
        _selectedNodeId.value = nodeId
        persist()
        val node = _nodes.value.firstOrNull { it.id == nodeId } ?: return
        if (_status.value == VpnStatus.CONNECTED) {
            onHotNodeSwitch?.invoke(node)
            showToast("已热切至 ${node.name}")
        }
    }

    fun setRoutingMode(mode: RoutingMode) {
        _routingMode.value = mode
        ruleEngine.setMode(mode)
        persist()
        showToast("已切换为${mode.displayName}模式")
    }

    fun saveCustomRules(text: String) {
        _customRulesText.value = text
        val parsed = RuleEngine.parseCustomRules(text)
        ruleEngine.update(customRules = parsed)
        persist()
        showToast("已保存 ${parsed.size} 条自定义规则")
    }

    fun appendCustomRule(host: String, action: RuleAction) {
        val clean = host.trim()
        if (clean.isEmpty()) return
        val line = if (RuleEngine.parseIPv4(clean) != null) {
            "IP-CIDR,$clean/32,${action.rawValue}"
        } else {
            "DOMAIN-SUFFIX,$clean,${action.rawValue}"
        }
        val existing = _customRulesText.value.trim()
        saveCustomRules(if (existing.isEmpty()) line else "$line\n$existing")
    }

    fun explainRule(host: String, port: Int = 443): RuleDecision = ruleEngine.evaluate(host, port)

    fun setTrafficInterceptEnabled(enabled: Boolean) {
        _trafficInterceptEnabled.value = enabled
        persist()
    }

    fun setAutoRefreshTraffic(enabled: Boolean) {
        _autoRefreshTraffic.value = enabled
        persist()
    }

    fun selectSubscription(id: String) {
        val list = _subscriptions.value
        val target = list.firstOrNull { it.id == id } ?: return
        _activeSubscriptionId.value = id
        _nodes.value = target.nodes
        if (_selectedNodeId.value == null || target.nodes.none { it.id == _selectedNodeId.value }) {
            _selectedNodeId.value = target.nodes.firstOrNull()?.id
        }
        _lastError.value = target.lastError
        persist()
    }

    fun addSubscription(name: String, url: String): SubscriptionProfile {
        val profile = SubscriptionProfile(name = name, url = url)
        _subscriptions.value = _subscriptions.value + profile
        selectSubscription(profile.id)
        return profile
    }

    fun updateActiveSubscriptionUrl(url: String) {
        val activeId = _activeSubscriptionId.value ?: return
        _subscriptions.value = _subscriptions.value.map {
            if (it.id == activeId) it.copy(url = url) else it
        }
        persist()
    }

    fun deleteSubscription(id: String) {
        val list = _subscriptions.value
        if (list.size <= 1) {
            _lastError.value = "至少保留一个订阅服务"
            return
        }
        val next = list.filterNot { it.id == id }
        _subscriptions.value = next
        if (_activeSubscriptionId.value == id) {
            selectSubscription(next.first().id)
        } else {
            persist()
        }
    }

    fun importSubscriptionText(raw: String) {
        val activeId = _activeSubscriptionId.value ?: return
        try {
            val bundle = SubscriptionParser.parseWithRules(raw)
            applyParsedBundle(activeId, bundle)
            showToast("已导入 ${bundle.nodes.size} 个节点，${bundle.rules.size} 条规则")
        } catch (e: Throwable) {
            _lastError.value = "导入失败：${e.message}"
        }
    }

    suspend fun fetchActiveSubscription() = withContext(Dispatchers.IO) {
        val profile = activeSubscription ?: run {
            _lastError.value = "请先选择订阅服务"
            return@withContext
        }
        val rawUrl = profile.url.trim()
        if (rawUrl.isEmpty()) {
            _lastError.value = "请填写有效的订阅 URL"
            return@withContext
        }
        _isLoadingSubscription.value = true
        _lastError.value = null
        try {
            val conn = (URL(rawUrl).openConnection(Proxy.NO_PROXY) as HttpURLConnection).apply {
                connectTimeout = 20_000
                readTimeout = 30_000
                setRequestProperty("User-Agent", "ClashMeta/1.18.0")
                setRequestProperty("Accept", "*/*")
            }
            val code = conn.responseCode
            val bodyBytes = (if (code in 200..299) conn.inputStream else conn.errorStream)?.readBytes() ?: ByteArray(0)
            conn.disconnect()
            if (code !in 200..299) {
                throw IllegalStateException("HTTP $code")
            }
            val text = decodeSubscriptionBody(bodyBytes)
            val bundle = SubscriptionParser.parseWithRules(text)
            applyParsedBundle(profile.id, bundle)
            showToast("已更新 ${bundle.nodes.size} 个节点")
        } catch (e: Throwable) {
            val msg = "拉取失败：${e.message}"
            _lastError.value = msg
            _subscriptions.value = _subscriptions.value.map {
                if (it.id == profile.id) it.copy(lastError = msg) else it
            }
            persist()
        } finally {
            _isLoadingSubscription.value = false
        }
    }

    private fun decodeSubscriptionBody(bytes: ByteArray): String {
        val text = String(bytes, Charsets.UTF_8).trim()
        if (!text.contains("proxies:") && !text.contains("[Proxy]") && !text.contains("#!")) {
            val decoded = runCatching {
                String(Base64.getMimeDecoder().decode(text), Charsets.UTF_8)
            }.getOrNull()
            if (decoded != null && (decoded.contains("proxies:") || decoded.contains("[Proxy]") || decoded.contains("cipher"))) {
                return decoded
            }
        }
        return text
    }

    private fun applyParsedBundle(activeId: String, bundle: SubscriptionParser.ParsedBundle) {
        val now = System.currentTimeMillis()
        _subscriptions.value = _subscriptions.value.map {
            if (it.id == activeId) it.copy(nodes = bundle.nodes, lastUpdatedMs = now, lastError = null, lastUsedMs = now)
            else it
        }
        _nodes.value = bundle.nodes
        if (_selectedNodeId.value == null || bundle.nodes.none { it.id == _selectedNodeId.value }) {
            _selectedNodeId.value = bundle.nodes.firstOrNull()?.id
        }
        if (bundle.rules.isNotEmpty()) {
            _subscriptionRules.value = bundle.rules
            ruleEngine.update(subscriptionRules = bundle.rules)
        }
        _lastError.value = null
        persist()
    }

    suspend fun testAllNodesLatency() = withContext(Dispatchers.IO) {
        if (_isTestingLatencies.value || _nodes.value.isEmpty()) return@withContext
        _isTestingLatencies.value = true
        try {
            val sem = Semaphore(8)
            val targets = _nodes.value
            val results = coroutineScope {
                targets.map { node ->
                    async {
                        sem.withPermit {
                            node.id to probeNodeTCP(node.server, node.port)
                        }
                    }
                }.awaitAll()
            }
            _nodeLatencies.value = _nodeLatencies.value + results.toMap()
        } finally {
            _isTestingLatencies.value = false
        }
    }

    fun selectFastestNode() {
        val latencies = _nodeLatencies.value
        val best = _nodes.value
            .mapNotNull { n -> latencies[n.id]?.takeIf { it > 0 }?.let { n to it } }
            .minByOrNull { it.second }
        if (best == null) {
            showToast("请先测速或暂无可达节点")
            return
        }
        selectNode(best.first.id)
        showToast("已选最快节点：${best.first.name}（${best.second} ms）")
    }

    private fun probeNodeTCP(host: String, port: Int, timeoutMs: Int = 2500): Int {
        val start = System.nanoTime()
        return try {
            Socket().use { sock ->
                sock.connect(InetSocketAddress(host, port), timeoutMs)
            }
            maxOf(1, ((System.nanoTime() - start) / 1_000_000L).toInt())
        } catch (_: Throwable) {
            -1
        }
    }

    suspend fun runConnectivityProbe() = withContext(Dispatchers.IO) {
        if (_status.value != VpnStatus.CONNECTED) {
            _lastError.value = "请先连接 VPN 再测连通"
            return@withContext
        }
        if (_isProbingConnectivity.value) return@withContext
        _isProbingConnectivity.value = true
        _connectivityStatusText.value = "正在连通测试…"
        try {
            val httpProxy = Proxy(Proxy.Type.HTTP, InetSocketAddress("127.0.0.1", LOCAL_HTTP_PORT))
            val checks = listOf(
                "Google" to "https://www.google.com/generate_204",
                "Baidu" to "https://www.baidu.com/",
                "GitHub" to "https://github.com/",
                "Cloudflare" to "https://1.1.1.1/cdn-cgi/trace"
            )
            val results = coroutineScope {
                checks.map { (name, urlStr) ->
                    async {
                        val t0 = System.currentTimeMillis()
                        try {
                            val conn = (URL(urlStr).openConnection(httpProxy) as HttpURLConnection).apply {
                                connectTimeout = 6_000
                                readTimeout = 6_000
                                instanceFollowRedirects = false
                            }
                            val code = conn.responseCode
                            conn.disconnect()
                            val ms = System.currentTimeMillis() - t0
                            ConnectivityProbeResult(name, code in 200..399, "HTTPS OK ($code · ${ms}ms)")
                        } catch (e: Throwable) {
                            ConnectivityProbeResult(name, false, e.message ?: "连接失败")
                        }
                    }
                }.awaitAll()
            }
            _connectivityResults.value = results
            val okNames = results.filter { it.ok }.map { it.name }
            _connectivityStatusText.value = when {
                okNames.size == results.size -> okNames.joinToString("、") + "都可达"
                okNames.isEmpty() -> "连通测试均未通过"
                else -> okNames.joinToString("、") + "可达"
            }
        } finally {
            _isProbingConnectivity.value = false
        }
    }

    private fun persist() {
        val sp = prefs ?: return
        sp.edit()
            .putString(KEY_SUBSCRIPTIONS, encodeSubscriptions(_subscriptions.value))
            .putString(KEY_ACTIVE_SUB_ID, _activeSubscriptionId.value)
            .putString(KEY_SELECTED_NODE_ID, _selectedNodeId.value)
            .putString(KEY_ROUTING_MODE, _routingMode.value.rawValue)
            .putString(KEY_CUSTOM_RULES, _customRulesText.value)
            .putString(KEY_SUB_RULES, encodeRules(_subscriptionRules.value))
            .putBoolean(KEY_TRAFFIC_ENABLED, _trafficInterceptEnabled.value)
            .putBoolean(KEY_AUTO_REFRESH, _autoRefreshTraffic.value)
            .apply()
    }

    private fun encodeSubscriptions(list: List<SubscriptionProfile>): String {
        val arr = JSONArray()
        for (p in list) {
            val obj = JSONObject()
                .put("id", p.id)
                .put("name", p.name)
                .put("url", p.url)
                .put("lastUpdatedMs", p.lastUpdatedMs ?: JSONObject.NULL)
                .put("lastError", p.lastError ?: JSONObject.NULL)
                .put("lastUsedMs", p.lastUsedMs ?: JSONObject.NULL)
            val nodesArr = JSONArray()
            for (n in p.nodes) {
                nodesArr.put(
                    JSONObject()
                        .put("name", n.name)
                        .put("type", n.type)
                        .put("server", n.server)
                        .put("port", n.port)
                        .put("username", n.username ?: JSONObject.NULL)
                        .put("password", n.password ?: JSONObject.NULL)
                        .put("skipCertVerify", n.skipCertVerify)
                        .put("cipher", n.cipher ?: JSONObject.NULL)
                        .put("sni", n.sni ?: JSONObject.NULL)
                        .put("uuid", n.uuid ?: JSONObject.NULL)
                        .put("flow", n.flow ?: JSONObject.NULL)
                        .put("tls", n.tls)
                )
            }
            obj.put("nodes", nodesArr)
            arr.put(obj)
        }
        return arr.toString()
    }

    private fun decodeSubscriptions(json: String?): List<SubscriptionProfile> {
        if (json.isNullOrBlank()) return emptyList()
        return runCatching {
            val arr = JSONArray(json)
            (0 until arr.length()).map { i ->
                val obj = arr.getJSONObject(i)
                val nodesArr = obj.optJSONArray("nodes") ?: JSONArray()
                val nodes = (0 until nodesArr.length()).map { j ->
                    val n = nodesArr.getJSONObject(j)
                    ProxyNode(
                        name = n.getString("name"),
                        type = n.getString("type"),
                        server = n.getString("server"),
                        port = n.getInt("port"),
                        username = n.optString("username").takeIf { !n.isNull("username") && it.isNotEmpty() },
                        password = n.optString("password").takeIf { !n.isNull("password") && it.isNotEmpty() },
                        skipCertVerify = n.optBoolean("skipCertVerify", false),
                        cipher = n.optString("cipher").takeIf { !n.isNull("cipher") && it.isNotEmpty() },
                        sni = n.optString("sni").takeIf { !n.isNull("sni") && it.isNotEmpty() },
                        uuid = n.optString("uuid").takeIf { !n.isNull("uuid") && it.isNotEmpty() },
                        flow = n.optString("flow").takeIf { !n.isNull("flow") && it.isNotEmpty() },
                        tls = n.optBoolean("tls", false)
                    )
                }
                SubscriptionProfile(
                    id = obj.optString("id", UUID.randomUUID().toString()),
                    name = obj.optString("name", "订阅"),
                    url = obj.optString("url", ""),
                    nodes = nodes,
                    lastUpdatedMs = if (obj.isNull("lastUpdatedMs")) null else obj.optLong("lastUpdatedMs"),
                    lastError = if (obj.isNull("lastError")) null else obj.optString("lastError"),
                    lastUsedMs = if (obj.isNull("lastUsedMs")) null else obj.optLong("lastUsedMs")
                )
            }
        }.getOrDefault(emptyList())
    }

    private fun encodeRules(rules: List<RoutingRule>): String {
        val arr = JSONArray()
        for (r in rules.take(2000)) {
            arr.put(
                JSONObject()
                    .put("kind", r.kind.name)
                    .put("pattern", r.pattern)
                    .put("action", r.action.name)
                    .put("raw", r.raw)
                    .put("source", r.source)
            )
        }
        return arr.toString()
    }

    private fun decodeRules(json: String?): List<RoutingRule> {
        if (json.isNullOrBlank()) return emptyList()
        return runCatching {
            val arr = JSONArray(json)
            (0 until arr.length()).mapNotNull { i ->
                val obj = arr.getJSONObject(i)
                val kind = runCatching { RuleKind.valueOf(obj.getString("kind")) }.getOrNull() ?: return@mapNotNull null
                val action = runCatching { RuleAction.valueOf(obj.getString("action")) }.getOrNull() ?: return@mapNotNull null
                RoutingRule(
                    kind = kind,
                    pattern = obj.optString("pattern", ""),
                    action = action,
                    raw = obj.optString("raw", ""),
                    source = obj.optString("source", "subscription")
                )
            }
        }.getOrDefault(emptyList())
    }
}
