import SwiftUI
import TsubasaCore
import UIKit
import YamabikoShared

struct NodesView: View {
    @Environment(VPNManager.self) private var vpn
    @Environment(\.colorScheme) private var colorScheme

    @State private var showImportSheet = false
    @State private var editingNode: NodeConfig?
    @State private var showNewNodeSheet = false

    private var accent: Color {
        vpn.currentLine.accentColor(for: colorScheme)
    }

    var body: some View {
        NavigationStack {
            Group {
                if vpn.config.nodes.isEmpty {
                    emptyStateView
                } else {
                    nodeListView
                }
            }
            .navigationTitle("节点")
            .navigationBarTitleDisplayMode(.large)
            .toolbar {
                ToolbarItemGroup(placement: .topBarTrailing) {
                    if !vpn.config.nodes.isEmpty {
                        Button {
                            Task { await vpn.checkAllNodes() }
                        } label: {
                            if vpn.isProbingNodes {
                                ProgressView()
                            } else {
                                Image(systemName: "bolt.horizontal.circle")
                                    .font(.body.weight(.medium))
                            }
                        }
                        .disabled(vpn.isProbingNodes)
                        .accessibilityLabel("批量测速")
                    }

                    Menu {
                        Button {
                            showImportSheet = true
                        } label: {
                            Label("导入 tsubasa:// 链接", systemImage: "link.badge.plus")
                        }
                        Button {
                            showNewNodeSheet = true
                        } label: {
                            Label("手动添加节点", systemImage: "plus")
                        }
                    } label: {
                        Image(systemName: "plus")
                            .font(.body.weight(.semibold))
                    }
                    .accessibilityLabel("添加节点")
                }
            }
            .sheet(isPresented: $showImportSheet) {
                ImportNodeSheet()
            }
            .sheet(isPresented: $showNewNodeSheet) {
                NodeEditorSheet(initialNode: nil)
            }
            .sheet(item: $editingNode) { node in
                NodeEditorSheet(initialNode: node)
            }
        }
    }

    private var emptyStateView: some View {
        ContentUnavailableView {
            Label("还没有节点", systemImage: "point.3.connected.trianglepath.dotted")
        } description: {
            Text("粘贴服务端分享的 tsubasa:// 链接，或手动填写服务器地址与密钥。")
        } actions: {
            VStack(spacing: 10) {
                Button {
                    showImportSheet = true
                } label: {
                    Label("导入节点链接", systemImage: "link.badge.plus")
                        .frame(minWidth: 180)
                }
                .buttonStyle(.borderedProminent)
                .tint(accent)

                Button {
                    showNewNodeSheet = true
                } label: {
                    Text("手动添加节点")
                        .frame(minWidth: 180)
                }
                .buttonStyle(.bordered)
            }
        }
        .background(Color(uiColor: .systemGroupedBackground))
    }

    private var nodeListView: some View {
        List {
            Section {
                ForEach(vpn.config.nodes) { node in
                    nodeRow(node)
                }
                .onDelete { offsets in
                    for idx in offsets {
                        vpn.deleteNode(vpn.config.nodes[idx])
                    }
                }
            } header: {
                Text("已保存节点（\(vpn.config.nodes.count)）")
            } footer: {
                Text("轻点选择节点，左滑可删除，或点击操作按钮复制分享链接与编辑参数。")
            }
        }
        .listStyle(.insetGrouped)
    }

    private func nodeRow(_ node: NodeConfig) -> some View {
        let isSelected = vpn.activeNode?.id == node.id

        return HStack(spacing: 12) {
            Button {
                Task { await vpn.switchNode(node) }
            } label: {
                HStack(spacing: 10) {
                    Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                        .font(.title3)
                        .foregroundStyle(isSelected ? accent : .secondary.opacity(0.45))

                    VStack(alignment: .leading, spacing: 3) {
                        HStack(spacing: 6) {
                            Text(node.name)
                                .font(.body.weight(.semibold))
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                            Text(node.obfsShortName)
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(accent)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Capsule().fill(accent.opacity(0.13)))
                            if node.pqEnabled {
                                Text("PQ")
                                    .font(.caption2.weight(.semibold))
                                    .foregroundStyle(.secondary)
                                    .padding(.horizontal, 5)
                                    .padding(.vertical, 2)
                                    .background(Capsule().fill(Color.primary.opacity(colorScheme == .dark ? 0.08 : 0.06)))
                            }
                        }
                        Text(node.server)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            Spacer(minLength: 4)

            if let probe = vpn.nodeProbeResults[node.id] {
                probeBadge(probe)
            }

            Button {
                UIPasteboard.general.string = node.shareURI
                vpn.showToast("已复制「\(node.name)」链接")
            } label: {
                Image(systemName: "doc.on.doc")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .padding(8)
            }
            .buttonStyle(.borderless)
            .accessibilityLabel("复制节点链接")

            Button {
                editingNode = node
            } label: {
                Image(systemName: "slider.horizontal.3")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .padding(8)
            }
            .buttonStyle(.borderless)
            .accessibilityLabel("编辑节点")
        }
        .padding(.vertical, 2)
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
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .background(Capsule().fill(color.opacity(0.14)))
    }
}

// MARK: - Import tsubasa:// Sheet

private struct ImportNodeSheet: View {
    @Environment(VPNManager.self) private var vpn
    @Environment(\.dismiss) private var dismiss

    @State private var inputText = ""
    @State private var customName = ""
    @State private var errorMsg: String?

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextEditor(text: $inputText)
                        .font(.footnote.monospaced())
                        .frame(minHeight: 110)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                } header: {
                    HStack {
                        Text("节点链接")
                        Spacer()
                        Button("从剪贴板粘贴") {
                            if let clip = UIPasteboard.general.string {
                                inputText = clip.trimmingCharacters(in: .whitespacesAndNewlines)
                                errorMsg = nil
                            }
                        }
                        .font(.caption.weight(.semibold))
                    }
                } footer: {
                    Text("支持 tsubasa://密钥@主机:端口?look=quic&sni=域名 或 obfs=quic&hop=15000-15999#名称")
                }

                Section("备注名称（可选）") {
                    TextField("留空自动读取链接中的名称", text: $customName)
                }

                if let errorMsg {
                    Section {
                        Text(errorMsg)
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                }
            }
            .navigationTitle("导入节点")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("导入") {
                        do {
                            _ = try vpn.importNode(input: inputText, customName: customName)
                            dismiss()
                        } catch {
                            errorMsg = error.localizedDescription
                        }
                    }
                    .fontWeight(.semibold)
                    .disabled(inputText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
        }
    }
}

// MARK: - Add / Edit Node Sheet

private struct NodeEditorSheet: View {
    @Environment(VPNManager.self) private var vpn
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

    private var coverDomainBinding: Binding<String> {
        Binding(
            get: { draft.lookName.isEmpty ? draft.tcpSNI : draft.lookName },
            set: { newVal in
                draft.lookName = newVal
                draft.tcpSNI = newVal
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
        NavigationStack {
            Form {
                Section("基本配置") {
                    TextField("节点名称（如 香港节点）", text: $draft.name)
                    TextField("服务器地址（主机或 IP:端口）", text: $draft.server)
                        .keyboardType(.URL)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()

                    HStack {
                        Group {
                            if showPassword {
                                TextField("连接密钥", text: $draft.password)
                            } else {
                                SecureField("连接密钥", text: $draft.password)
                            }
                        }
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()

                        Button {
                            showPassword.toggle()
                        } label: {
                            Image(systemName: showPassword ? "eye.slash" : "eye")
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.borderless)
                        .accessibilityLabel(showPassword ? "隐藏密钥" : "显示密钥")
                    }
                }

                Section {
                    DisclosureGroup("高级网络选项", isExpanded: $showAdvanced) {
                        Picker("伪装协议", selection: disguiseSelection) {
                            Text("QUIC 浏览器拟态 (Chrome)").tag("look:quic")
                            Text("TLS 浏览器拟态 (Chrome)").tag("look:tls")
                            Text("QUIC 伪装（兼容）").tag("quic")
                            Text("DTLS 1.2").tag("dtls")
                            Text("随机流").tag("none")
                            Text("TLS").tag("tls")
                        }

                        Text("v312.25+ 服务端会自动识别客户端伪装，无需单独配置服务端参数。")
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        if isMimicSelected {
                            HStack {
                                Text("伪装域名 (SNI)")
                                Spacer()
                                TextField("必填，如 www.cloudflare.com", text: coverDomainBinding)
                                    .multilineTextAlignment(.trailing)
                                    .keyboardType(.URL)
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled()
                            }
                        }

                        Toggle("抗量子加密 (ML-KEM-768)", isOn: $draft.pqEnabled)

                        Picker("传输策略", selection: $draft.transport) {
                            Text("自动（UDP 优先）").tag("auto")
                            Text("仅 UDP").tag("udp")
                            Text("仅 TCP (TLS)").tag("tcp")
                        }

                        Stepper("多路径并发：\(draft.paths) 路", value: $draft.paths, in: 1...8)

                        HStack {
                            Text("端口跳跃")
                            Spacer()
                            TextField("15000-15999", text: $draft.portHop)
                                .multilineTextAlignment(.trailing)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                        }

                        HStack {
                            Text("备用地址 (also)")
                            Spacer()
                            TextField("逗号分隔，可选", text: alsoTextBinding)
                                .multilineTextAlignment(.trailing)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                        }

                        if !isMimicSelected {
                            HStack {
                                Text("TLS 域名 (SNI)")
                                Spacer()
                                TextField("可选，TCP 回落校验", text: $draft.tcpSNI)
                                    .multilineTextAlignment(.trailing)
                                    .keyboardType(.URL)
                                    .textInputAutocapitalization(.never)
                                    .autocorrectionDisabled()
                            }
                        }

                        HStack {
                            Text("内网地址")
                            Spacer()
                            TextField("留空自动分配", text: $draft.tunAddr)
                                .multilineTextAlignment(.trailing)
                                .textInputAutocapitalization(.never)
                                .autocorrectionDisabled()
                        }
                    }
                }

                if let errorMsg {
                    Section {
                        Text(errorMsg)
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                }
            }
            .navigationTitle(initialNode == nil ? "添加节点" : "编辑节点")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") {
                        do {
                            try vpn.saveNode(draft)
                            dismiss()
                        } catch {
                            errorMsg = error.localizedDescription
                        }
                    }
                    .fontWeight(.semibold)
                }
            }
        }
    }
}
