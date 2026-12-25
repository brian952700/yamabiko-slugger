import AppKit
import SwiftUI
import TsubasaCore
import YamabikoShared

struct MacNodesView: View {
    @Environment(MacAppState.self) private var state
    @Environment(\.colorScheme) private var colorScheme

    @State private var showImportSheet = false
    @State private var showAddSheet = false
    @State private var editingNode: NodeConfig?

    private var accent: Color {
        state.currentLine.accentColor(for: colorScheme)
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Text("共 \(state.config.nodes.count) 个节点")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                Spacer()
                Button {
                    Task { await state.checkAllNodes() }
                } label: {
                    if state.isProbingNodes {
                        HStack(spacing: 5) {
                            ProgressView().controlSize(.small)
                            Text("测速中")
                        }
                    } else {
                        Label("测速", systemImage: "bolt.horizontal.circle")
                    }
                }
                .buttonStyle(.bordered)
                .tint(.primary)
                .disabled(state.isProbingNodes || state.config.nodes.isEmpty)

                Button {
                    showImportSheet = true
                } label: {
                    Label("导入链接", systemImage: "link.badge.plus")
                }
                .buttonStyle(.bordered)
                .tint(.primary)

                Button {
                    showAddSheet = true
                } label: {
                    Label("添加节点", systemImage: "plus")
                }
                .buttonStyle(.borderedProminent)
                .tint(accent)
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 12)

            Divider().opacity(0.6)

            if state.config.nodes.isEmpty {
                ContentUnavailableView {
                    Label("还没有节点", systemImage: "point.3.connected.trianglepath.dotted")
                } description: {
                    Text("粘贴服务端分享的 tsubasa:// 链接，或手动填写服务器地址与密钥。")
                } actions: {
                    HStack(spacing: 10) {
                        Button("导入节点链接") { showImportSheet = true }
                            .buttonStyle(.borderedProminent)
                            .tint(accent)
                        Button("手动添加节点") { showAddSheet = true }
                            .buttonStyle(.bordered)
                    }
                }
            } else {
                ScrollView {
                    VStack(spacing: 10) {
                        ForEach(state.config.nodes) { node in
                            nodeRow(node)
                        }
                    }
                    .padding(20)
                }
            }
        }
        .sheet(isPresented: $showImportSheet) {
            MacImportSheet()
        }
        .sheet(isPresented: $showAddSheet) {
            MacNodeEditorSheet(initialNode: nil)
        }
        .sheet(item: $editingNode) { node in
            MacNodeEditorSheet(initialNode: node)
        }
    }

    private func nodeRow(_ node: NodeConfig) -> some View {
        let selected = state.activeNode?.id == node.id

        return HStack(spacing: 12) {
            Button {
                let switched = state.activeNode?.id != node.id
                state.selectNode(node)
                if switched && state.isConnected {
                    state.showToast("正在切换到「\(node.name)」…")
                    Task { await state.connect(node: node) }
                } else {
                    state.showToast("已切换到「\(node.name)」")
                }
            } label: {
                HStack(spacing: 10) {
                    Image(systemName: selected ? "checkmark.circle.fill" : "circle")
                        .font(.title3)
                        .foregroundStyle(selected ? accent : .secondary.opacity(0.45))

                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 6) {
                            Text(node.name).font(.body.weight(.semibold))
                            Text(node.obfsShortName)
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(accent)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Capsule().fill(accent.opacity(0.14)))
                            if node.pqEnabled {
                                Text("PQ")
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(.secondary)
                                    .padding(.horizontal, 5)
                                    .padding(.vertical, 2)
                                    .background(Capsule().fill(Color.primary.opacity(colorScheme == .dark ? 0.08 : 0.05)))
                            }
                            if node.transport.lowercased().hasPrefix("faketcp") {
                                Text("Fake-TCP")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(Capsule().fill(Color.primary.opacity(colorScheme == .dark ? 0.06 : 0.045)))
                            }
                            if !node.portHop.isEmpty {
                                Text("端口跳跃")
                                    .font(.caption2)
                                    .foregroundStyle(.secondary)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(Capsule().fill(Color.primary.opacity(colorScheme == .dark ? 0.06 : 0.045)))
                            }
                        }
                        Text(node.server)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                    }
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            Spacer()

            if let probe = state.nodeProbeResults[node.id] {
                probeBadge(probe)
            }

            Button("复制链接") {
                state.copyToClipboard(node.shareURI, toast: "已复制「\(node.name)」分享链接")
            }
            .buttonStyle(.bordered)
            .tint(.primary)
            .controlSize(.small)

            Button("编辑") {
                editingNode = node
            }
            .buttonStyle(.bordered)
            .tint(.primary)
            .controlSize(.small)

            Button(role: .destructive) {
                state.deleteNode(node)
            } label: {
                Image(systemName: "trash")
            }
            .buttonStyle(.bordered)
            .tint(.red)
            .controlSize(.small)
        }
        .macCard()
    }

    private func probeBadge(_ res: NodeProbeResult) -> some View {
        let (label, color): (String, Color) = {
            switch res.status {
            case .reachable:
                let ms = res.rttMs ?? 0
                let c: Color = ms < 120 ? .green : (ms < 260 ? .orange : .red)
                return ("\(ms) ms", c)
            case .unchecked:
                return (res.note ?? "未测", .secondary)
            case .unreachable:
                return (res.note ?? "超时", .red)
            }
        }()
        return Text(label)
            .font(.caption2.weight(.semibold).monospacedDigit())
            .foregroundStyle(color)
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(Capsule().fill(color.opacity(0.14)))
    }
}

private struct MacImportSheet: View {
    @Environment(MacAppState.self) private var state
    @Environment(\.dismiss) private var dismiss

    @State private var input = ""
    @State private var customName = ""
    @State private var errorMsg: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Text("导入节点链接").font(.title3.weight(.bold))
                Spacer()
                Button("粘贴剪贴板") {
                    if let s = NSPasteboard.general.string(forType: .string) {
                        input = s.trimmingCharacters(in: .whitespacesAndNewlines)
                        errorMsg = nil
                    }
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }

            TextEditor(text: $input)
                .font(.footnote.monospaced())
                .frame(height: 90)
                .overlay(RoundedRectangle(cornerRadius: 8).stroke(.separator))

            TextField("备注名称（可选，留空自动读取链接名称）", text: $customName)
                .textFieldStyle(.roundedBorder)

            if let errorMsg {
                Text(errorMsg).font(.caption).foregroundStyle(.red)
            }

            HStack {
                Spacer()
                Button("取消") { dismiss() }
                Button("导入") {
                    do {
                        try state.importNode(input: input, customName: customName)
                        dismiss()
                    } catch {
                        errorMsg = error.localizedDescription
                    }
                }
                .buttonStyle(.borderedProminent)
                .disabled(input.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(20)
        .frame(width: 460)
    }
}

private struct MacNodeEditorSheet: View {
    @Environment(MacAppState.self) private var state
    @Environment(\.dismiss) private var dismiss

    let initialNode: NodeConfig?
    @State private var draft: NodeConfig
    @State private var showPassword = false
    @State private var showAdvanced = false
    @State private var errorMsg: String?

    init(initialNode: NodeConfig?) {
        self.initialNode = initialNode
        _draft = State(initialValue: initialNode ?? NodeConfig.emptyTemplate())
    }

    private var disguiseSelection: Binding<String> {
        Binding(
            get: {
                let lk = draft.look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                if lk == "quic" { return "look:quic" }
                if lk == "tls" { return "look:tls" }
                return draft.obfsPrefix.isEmpty ? "quic" : draft.obfsPrefix.lowercased()
            },
            set: { val in
                if val == "look:quic" {
                    draft.look = "quic"
                    draft.obfsEnabled = false
                    if draft.lookName.isEmpty && !draft.tcpSNI.isEmpty {
                        draft.lookName = draft.tcpSNI
                    }
                } else if val == "look:tls" {
                    draft.look = "tls"
                    draft.obfsEnabled = false
                    if draft.lookName.isEmpty && !draft.tcpSNI.isEmpty {
                        draft.lookName = draft.tcpSNI
                    }
                } else {
                    draft.look = ""
                    draft.obfsEnabled = true
                    draft.obfsPrefix = val
                }
            }
        )
    }

    private var isMimicSelected: Bool {
        let lk = draft.look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return lk == "quic" || lk == "tls"
    }

    private var isFakeTCPSelected: Bool {
        let tr = draft.transport.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return tr == "faketcp" || tr == "faketcp-auto"
    }

    private var coverDomainBinding: Binding<String> {
        Binding(
            get: { draft.lookName.isEmpty ? draft.tcpSNI : draft.lookName },
            set: { newVal in
                draft.lookName = newVal
                draft.tcpSNI = newVal
            }
        )
    }

    private var fakeTCPPortTextBinding: Binding<String> {
        Binding(
            get: { draft.fakeTCPPort > 0 ? String(draft.fakeTCPPort) : "" },
            set: { raw in
                let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed.isEmpty {
                    draft.fakeTCPPort = 0
                } else if let p = Int(trimmed), p >= 0, p <= 65535 {
                    draft.fakeTCPPort = p
                }
            }
        )
    }

    private var alsoTextBinding: Binding<String> {
        Binding(
            get: { draft.also.joined(separator: ",") },
            set: { raw in
                draft.also = raw
                    .split(separator: ",")
                    .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                    .filter { !$0.isEmpty }
            }
        )
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(initialNode == nil ? "添加节点" : "编辑节点").font(.title3.weight(.bold))

            Form {
                TextField("节点名称", text: $draft.name)
                TextField("服务器地址（主机:端口）", text: $draft.server)
                HStack {
                    if showPassword {
                        TextField("连接密钥", text: $draft.password)
                    } else {
                        SecureField("连接密钥", text: $draft.password)
                    }
                    Button {
                        showPassword.toggle()
                    } label: {
                        Image(systemName: showPassword ? "eye.slash" : "eye")
                    }
                    .buttonStyle(.borderless)
                }

                DisclosureGroup("高级网络选项", isExpanded: $showAdvanced) {
                    Picker("伪装协议", selection: disguiseSelection) {
                        Text("QUIC 浏览器拟态 (Chrome)").tag("look:quic")
                        Text("TLS 浏览器拟态 (Chrome)").tag("look:tls")
                        Text("QUIC 伪装（兼容）").tag("quic")
                        Text("DTLS 1.2").tag("dtls")
                        Text("随机流").tag("none")
                        Text("TLS").tag("tls")
                    }
                    Text("v312.25+ 服务端会自动识别客户端伪装，无需单独匹配服务端参数；旧版兼容 QUIC/DTLS 伪装将自动以兼容模式通信。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    if isMimicSelected {
                        TextField("伪装域名 (SNI，必填，如 www.cloudflare.com)", text: coverDomainBinding)
                    }
                    Toggle("抗量子加密 (ML-KEM-768)", isOn: $draft.pqEnabled)
                    Picker("传输策略", selection: $draft.transport) {
                        Text("自动（UDP 优先）").tag("auto")
                        Text("仅 UDP").tag("udp")
                        Text("仅 TCP (TLS)").tag("tcp")
                        Text("Fake-TCP（需 root TUN 服务）").tag("faketcp")
                        Text("Fake-TCP 自动切换（UDP/Fake-TCP）").tag("faketcp-auto")
                    }
                    if isFakeTCPSelected {
                        TextField("Fake-TCP 端口（留空复用服务器端口）", text: fakeTCPPortTextBinding)
                        Text("Fake-TCP 仅在 macOS root 后台服务（TUN 特权助手）下使用原生 XNU 原始套接字 + BPF；非 root 环境将自动回落至 TCP/TLS。")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Stepper("多路径并发：\(draft.paths) 路", value: $draft.paths, in: 1...8)
                    TextField("端口跳跃范围（如 15000-15999）", text: $draft.portHop)
                    TextField("备用地址（also，逗号分隔，可选）", text: alsoTextBinding)
                    if !isMimicSelected {
                        TextField("TLS 域名 (SNI，可选)", text: $draft.tcpSNI)
                    }
                    TextField("自定义内网地址（留空自动分配）", text: $draft.tunAddr)
                }
            }
            .formStyle(.grouped)

            if let errorMsg {
                Text(errorMsg).font(.caption).foregroundStyle(.red)
            }

            HStack {
                Spacer()
                Button("取消") { dismiss() }
                Button("保存") {
                    do {
                        try state.saveNode(draft)
                        dismiss()
                    } catch {
                        errorMsg = error.localizedDescription
                    }
                }
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(20)
        .frame(width: 480)
    }
}
