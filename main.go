package main

import (
	"context"
	crand "crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/egoist/mygo"
	"yamabiko-ios/modules/vpn"
)

const appDisplayVersion = "1.0.6"

//go:embed all:web
var embeddedWeb embed.FS

// NodeConfig stores one user-editable VPS exit node.
type NodeConfig struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Server          string   `json:"server"`
	Password        string   `json:"password"`
	TunAddr         string   `json:"tun_addr"`
	TunMTU          int      `json:"tun_mtu"`
	Transport       string   `json:"transport"`
	TCPSNI          string   `json:"tcp_sni"`
	TCPInsecure     bool     `json:"tcp_insecure"`
	PortHop         string   `json:"port_hop"`
	PortHopInterval string   `json:"port_hop_interval"`
	Paths           int      `json:"paths"`
	ObfsEnabled     bool     `json:"obfs_enabled"`
	ObfsPrefix      string   `json:"obfs_prefix"`
	FECEnabled      bool     `json:"fec_enabled"`
	FECGen          int      `json:"fec_gen"`
	FECMin          int      `json:"fec_min"`
	FECTarget       float64  `json:"fec_target"`
	FECHARQ         bool     `json:"fec_harq"`
	Reorder         bool     `json:"reorder"`
	Keepalive       string   `json:"keepalive"`
	DNS             []string `json:"dns"`
}

// LookTheme matches the official Yamabiko Shinkansen palette + night toggle.
type LookTheme struct {
	Line  int  `json:"line"`
	Night bool `json:"night"`
}

// AppConfig is persisted inside the iOS/macOS app data directory.
type AppConfig struct {
	ActiveID      string       `json:"active_id"`
	DeviceTunAddr string       `json:"device_tun_addr,omitempty"`
	Nodes         []NodeConfig `json:"nodes"`
	Look          LookTheme    `json:"look"`
}

// TunnelPayload is passed to PacketTunnel.appex with a pre-derived 32-byte
// Argon2id PSK hex so the 50 MiB iOS extension never allocates 64 MiB for KDF.
type TunnelPayload struct {
	Name            string   `json:"name"`
	Server          string   `json:"server"`
	PSKHex          string   `json:"psk_hex"`
	TunAddr         string   `json:"tun_addr"`
	TunMTU          int      `json:"tun_mtu"`
	Transport       string   `json:"transport"`
	TCPSNI          string   `json:"tcp_sni"`
	TCPInsecure     bool     `json:"tcp_insecure"`
	PortHop         string   `json:"port_hop"`
	PortHopInterval string   `json:"port_hop_interval"`
	Paths           int      `json:"paths"`
	ObfsEnabled     bool     `json:"obfs_enabled"`
	ObfsPrefix      string   `json:"obfs_prefix"`
	FECEnabled      bool     `json:"fec_enabled"`
	FECGen          int      `json:"fec_gen"`
	FECMin          int      `json:"fec_min"`
	FECTarget       float64  `json:"fec_target"`
	FECHARQ         bool     `json:"fec_harq"`
	Reorder         bool     `json:"reorder"`
	Keepalive       string   `json:"keepalive"`
	DNS             []string `json:"dns"`
}

// generateDeviceTunAddr allocates a persistent per-device inner IP in
// 10.9.0.16–10.9.0.250/24 so multiple devices sharing one server never collide
// without asking the user to manually configure virtual IPs.
func generateDeviceTunAddr() string {
	var b [1]byte
	if _, err := crand.Read(b[:]); err != nil {
		return "10.9.0.42/24"
	}
	host := 16 + int(b[0])%235 // 16..250 inclusive
	return fmt.Sprintf("10.9.0.%d/24", host)
}

// defaultNodeTemplate returns clean protocol defaults for a newly imported or
// manually created node (with no pre-populated server address or secret).
func defaultNodeTemplate() NodeConfig {
	return NodeConfig{
		TunAddr:         "", // empty = automatically use persisted DeviceTunAddr
		TunMTU:          1280,
		Transport:       "auto",
		TCPInsecure:     false,
		PortHop:         "15000-15999",
		PortHopInterval: "120s",
		Paths:           4,
		ObfsEnabled:     true,
		ObfsPrefix:      "quic",
		FECEnabled:      true,
		FECGen:          16,
		FECMin:          1,
		FECTarget:       0.001,
		FECHARQ:         true,
		Reorder:         true,
		Keepalive:       "15s",
		DNS:             []string{"1.1.1.1", "8.8.8.8"},
	}
}

func defaultAppConfig() AppConfig {
	return AppConfig{
		ActiveID:      "",
		DeviceTunAddr: generateDeviceTunAddr(),
		Nodes:         []NodeConfig{},
		Look:          LookTheme{Line: 0, Night: false},
	}
}

type Backend struct {
	mu           sync.Mutex
	cfg          AppConfig
	cfgPath      string
	pskCache     map[string]string // password -> 64-char hex PSK
	ctrl         vpn.Controller
	vpnSupported bool
}

func newBackend() *Backend {
	dir, err := mygo.App.Path(mygo.PathUserData)
	if err != nil || dir == "" {
		dir = filepath.Join(os.TempDir(), "yamabiko-ios")
	}
	_ = os.MkdirAll(dir, 0o755)
	b := &Backend{
		cfg:      defaultAppConfig(),
		cfgPath:  filepath.Join(dir, "config.json"),
		pskCache: make(map[string]string),
	}
	b.loadConfig()
	ctrl, err := vpn.NewController()
	if err == nil {
		b.ctrl = ctrl
		b.vpnSupported = true
	} else if !errors.Is(err, errors.ErrUnsupported) {
		log.Printf("yamabiko-ios: vpn controller init: %v", err)
	}
	return b
}

func (b *Backend) loadConfig() {
	raw, err := os.ReadFile(b.cfgPath)
	if err != nil {
		b.saveConfigLocked()
		return
	}
	var loaded AppConfig
	if err := json.Unmarshal(raw, &loaded); err == nil {
		if loaded.Nodes == nil {
			loaded.Nodes = []NodeConfig{}
		}
		migrated := false
		if strings.TrimSpace(loaded.DeviceTunAddr) == "" {
			loaded.DeviceTunAddr = generateDeviceTunAddr()
			migrated = true
		}
		for i := range loaded.Nodes {
			if loaded.Nodes[i].TunMTU == 0 {
				loaded.Nodes[i].TunMTU = 1280
				migrated = true
			}
		}
		b.cfg = loaded
		if len(b.cfg.Nodes) == 0 {
			b.cfg.ActiveID = ""
		} else if b.activeNodeLocked() == nil {
			b.cfg.ActiveID = b.cfg.Nodes[0].ID
		}
		if migrated {
			b.saveConfigLocked()
		}
	}
}

func (b *Backend) saveConfigLocked() {
	raw, err := json.MarshalIndent(b.cfg, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(b.cfgPath, raw, 0o600)
}

func (b *Backend) activeNodeLocked() *NodeConfig {
	for i := range b.cfg.Nodes {
		if b.cfg.Nodes[i].ID == b.cfg.ActiveID {
			return &b.cfg.Nodes[i]
		}
	}
	if len(b.cfg.Nodes) > 0 {
		return &b.cfg.Nodes[0]
	}
	return nil
}

func (b *Backend) derivePSKHex(password string) string {
	b.mu.Lock()
	if cached, ok := b.pskCache[password]; ok {
		b.mu.Unlock()
		return cached
	}
	b.mu.Unlock()

	// Derive Argon2id (64 MiB) safely in the Main App process, NOT in the 50 MiB iOS extension.
	pskHex := hex.EncodeToString(crypto.DerivePSK(password))
	b.mu.Lock()
	b.pskCache[password] = pskHex
	b.mu.Unlock()
	return pskHex
}

func buildShareURI(n NodeConfig) string {
	u := url.URL{
		Scheme:   "tsubasa",
		Host:     n.Server,
		Fragment: n.Name,
	}
	if n.Password != "" {
		u.User = url.User(n.Password)
	}
	q := url.Values{}
	if n.ObfsEnabled {
		p := n.ObfsPrefix
		if p == "" {
			p = "quic"
		}
		q.Set("obfs", p)
	}
	if n.Transport == "tcp" {
		q.Set("transport", "tcp")
	}
	if n.TCPSNI != "" {
		q.Set("sni", n.TCPSNI)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func parseImportInput(raw, customName string) (NodeConfig, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return NodeConfig{}, errors.New("请输入 tsubasa:// 链接或 名称=主机:端口")
	}
	n := defaultNodeTemplate()
	n.ID = fmt.Sprintf("node-%d", time.Now().UnixNano())

	if strings.HasPrefix(strings.ToLower(s), "tsubasa://") {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" || !strings.Contains(u.Host, ":") {
			return NodeConfig{}, errors.New("无效的 tsubasa:// 链接")
		}
		n.Server = u.Host
		if u.User != nil {
			pw := u.User.Username()
			if p2, ok := u.User.Password(); ok {
				pw += ":" + p2
			}
			n.Password = pw
		}
		q := u.Query()
		if obfs := strings.ToLower(strings.TrimSpace(q.Get("obfs"))); obfs != "" {
			// Keep ObfsEnabled=true even when obfs=none (ModePlain), matching server -obfs.
			n.ObfsEnabled = true
			n.ObfsPrefix = obfs
		}
		if tp := strings.ToLower(strings.TrimSpace(q.Get("transport"))); tp != "" {
			n.Transport = tp
		}
		if sni := strings.TrimSpace(q.Get("sni")); sni != "" {
			n.TCPSNI = sni
			n.TCPInsecure = false
		}
		if q.Has("hop") {
			hop := strings.TrimSpace(q.Get("hop"))
			if strings.EqualFold(hop, "none") || strings.EqualFold(hop, "off") {
				n.PortHop = ""
			} else {
				n.PortHop = hop
			}
		}
		if tun := strings.TrimSpace(q.Get("tun")); tun != "" {
			n.TunAddr = tun
		}
		name := strings.TrimSpace(customName)
		if name == "" {
			name = strings.TrimSpace(u.Fragment)
		}
		if name == "" {
			name = u.Hostname()
		}
		n.Name = name
		return n, nil
	}

	if name, hostPort, ok := strings.Cut(s, "="); ok {
		n.Name = strings.TrimSpace(name)
		n.Server = strings.TrimSpace(hostPort)
	} else {
		n.Server = s
		n.Name = strings.TrimSpace(customName)
		if n.Name == "" {
			n.Name = strings.Split(s, ":")[0]
		}
	}
	if n.Name == "" || !strings.Contains(n.Server, ":") {
		return NodeConfig{}, errors.New("格式错误：需要包含 主机:端口")
	}
	return n, nil
}

func (b *Backend) handler() http.Handler {
	mux := http.NewServeMux()
	writeJSON := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}

	mux.HandleFunc("/state", func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		cfg := b.cfg
		ctrl := b.ctrl
		supported := b.vpnSupported
		b.mu.Unlock()

		type nodeView struct {
			NodeConfig
			ShareURI string `json:"share_uri"`
		}
		nodes := make([]nodeView, len(cfg.Nodes))
		for i, n := range cfg.Nodes {
			nodes[i] = nodeView{NodeConfig: n, ShareURI: buildShareURI(n)}
		}

		vpnStatus := "disconnected"
		var connDate int64
		var telemetry json.RawMessage
		if ctrl != nil {
			ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
			st, err := ctrl.Query(ctx)
			cancel()
			if err == nil {
				vpnStatus = st.Status
				connDate = st.ConnectedDate
				if strings.TrimSpace(st.TelemetryJSON) != "" {
					telemetry = json.RawMessage(st.TelemetryJSON)
				}
			}
		}

		writeJSON(w, http.StatusOK, map[string]any{
			"version":       appDisplayVersion,
			"platform":      runtime.GOOS,
			"vpn_supported": supported,
			"vpn_status":    vpnStatus,
			"connected_at":  connDate,
			"telemetry":     telemetry,
			"active_id":     cfg.ActiveID,
			"nodes":         nodes,
			"look":          cfg.Look,
		})
	})

	mux.HandleFunc("/connect", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
			return
		}
		var req struct {
			NodeID string `json:"node_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)

		b.mu.Lock()
		if req.NodeID != "" {
			for _, n := range b.cfg.Nodes {
				if n.ID == req.NodeID {
					b.cfg.ActiveID = n.ID
					b.saveConfigLocked()
					break
				}
			}
		}
		nodePtr := b.activeNodeLocked()
		if nodePtr == nil {
			b.mu.Unlock()
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "尚未添加节点，请先前往「节点」页添加"})
			return
		}
		node := *nodePtr
		deviceTunAddr := b.cfg.DeviceTunAddr
		ctrl := b.ctrl
		b.mu.Unlock()

		if strings.TrimSpace(node.Server) == "" || !strings.Contains(node.Server, ":") {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "服务器地址无效，请检查节点配置"})
			return
		}
		if strings.TrimSpace(node.Password) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请先填写连接密钥"})
			return
		}

		if _, _, err := relay.ParsePortRange(node.PortHop); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if ctrl == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "桌面预览模式不支持启动系统 VPN"})
			return
		}

		effectiveTunAddr := strings.TrimSpace(node.TunAddr)
		if effectiveTunAddr == "" {
			effectiveTunAddr = deviceTunAddr
		}
		if effectiveTunAddr == "" {
			effectiveTunAddr = generateDeviceTunAddr()
		}

		pskHex := b.derivePSKHex(node.Password)
		payload := TunnelPayload{
			Name:            node.Name,
			Server:          node.Server,
			PSKHex:          pskHex,
			TunAddr:         effectiveTunAddr,
			TunMTU:          node.TunMTU,
			Transport:       node.Transport,
			TCPSNI:          node.TCPSNI,
			TCPInsecure:     node.TCPInsecure,
			PortHop:         node.PortHop,
			PortHopInterval: node.PortHopInterval,
			Paths:           node.Paths,
			ObfsEnabled:     node.ObfsEnabled,
			ObfsPrefix:      node.ObfsPrefix,
			FECEnabled:      node.FECEnabled,
			FECGen:          node.FECGen,
			FECMin:          node.FECMin,
			FECTarget:       node.FECTarget,
			FECHARQ:         node.FECHARQ,
			Reorder:         node.Reorder,
			Keepalive:       node.Keepalive,
			DNS:             node.DNS,
		}
		rawPayload, err := json.Marshal(payload)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}

		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		defer cancel()
		if err := ctrl.Connect(ctx, string(rawPayload)); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("/disconnect", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
			return
		}
		b.mu.Lock()
		ctrl := b.ctrl
		b.mu.Unlock()
		if ctrl == nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if err := ctrl.Disconnect(ctx); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("/nodes/import", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
			return
		}
		var req struct {
			Input string `json:"input"`
			Name  string `json:"name"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		node, err := parseImportInput(req.Input, req.Name)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		b.mu.Lock()
		b.cfg.Nodes = append(b.cfg.Nodes, node)
		b.cfg.ActiveID = node.ID
		b.saveConfigLocked()
		b.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "node": node})
	})

	mux.HandleFunc("/nodes/save", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
			return
		}
		var node NodeConfig
		if err := json.NewDecoder(r.Body).Decode(&node); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		node.Server = strings.TrimSpace(node.Server)
		node.Password = strings.TrimSpace(node.Password)
		node.Name = strings.TrimSpace(node.Name)
		if node.Server == "" || !strings.Contains(node.Server, ":") {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "服务器地址必须为 主机:端口"})
			return
		}
		if node.Password == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请填写连接密钥"})
			return
		}
		if _, _, err := relay.ParsePortRange(node.PortHop); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		tpl := defaultNodeTemplate()
		if node.Name == "" {
			node.Name = strings.Split(node.Server, ":")[0]
		}
		node.TunAddr = strings.TrimSpace(node.TunAddr)
		if node.TunMTU == 0 {
			node.TunMTU = tpl.TunMTU
		}
		if strings.TrimSpace(node.Transport) == "" {
			node.Transport = tpl.Transport
		}
		if strings.TrimSpace(node.PortHopInterval) == "" {
			node.PortHopInterval = tpl.PortHopInterval
		}
		if node.Paths <= 0 {
			node.Paths = tpl.Paths
		}
		if strings.TrimSpace(node.ObfsPrefix) == "" {
			node.ObfsPrefix = tpl.ObfsPrefix
		}
		if node.FECGen == 0 {
			node.FECGen = tpl.FECGen
		}
		if node.FECMin == 0 {
			node.FECMin = tpl.FECMin
		}
		if node.FECTarget == 0 {
			node.FECTarget = tpl.FECTarget
		}
		if strings.TrimSpace(node.Keepalive) == "" {
			node.Keepalive = tpl.Keepalive
		}
		if len(node.DNS) == 0 {
			node.DNS = tpl.DNS
		}
		b.mu.Lock()
		updated := false
		if node.ID != "" {
			for i := range b.cfg.Nodes {
				if b.cfg.Nodes[i].ID == node.ID {
					b.cfg.Nodes[i] = node
					updated = true
					break
				}
			}
		}
		if !updated {
			if node.ID == "" {
				node.ID = fmt.Sprintf("node-%d", time.Now().UnixNano())
			}
			b.cfg.Nodes = append(b.cfg.Nodes, node)
		}
		b.cfg.ActiveID = node.ID
		b.saveConfigLocked()
		b.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "node": node})
	})

	mux.HandleFunc("/nodes/select", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID string `json:"id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		b.mu.Lock()
		for _, n := range b.cfg.Nodes {
			if n.ID == req.ID {
				b.cfg.ActiveID = n.ID
				b.saveConfigLocked()
				break
			}
		}
		b.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("/nodes/delete", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID string `json:"id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		b.mu.Lock()
		next := make([]NodeConfig, 0, len(b.cfg.Nodes))
		for _, n := range b.cfg.Nodes {
			if n.ID != req.ID {
				next = append(next, n)
			}
		}
		b.cfg.Nodes = next
		if len(next) == 0 {
			b.cfg.ActiveID = ""
		} else if b.activeNodeLocked() == nil {
			b.cfg.ActiveID = next[0].ID
		}
		b.saveConfigLocked()
		b.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("/look", func(w http.ResponseWriter, r *http.Request) {
		var look LookTheme
		if err := json.NewDecoder(r.Body).Decode(&look); err == nil {
			b.mu.Lock()
			b.cfg.Look = look
			b.saveConfigLocked()
			b.mu.Unlock()
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	return mux
}

func main() {
	webFS, err := fs.Sub(embeddedWeb, "web")
	if err != nil {
		log.Fatal(err)
	}
	mygo.SetFrontend(webFS)

	backend := newBackend()
	mygo.Protocol.Handle("api", backend.handler())

	mygo.App.WhenReady(func() {
		mygo.NewWindow(mygo.WindowOptions{
			Title:  "Yamabiko",
			URL:    "/",
			Width:  420,
			Height: 820,
		})
	})
	if err := mygo.App.Run(); err != nil {
		log.Fatal(err)
	}
}
