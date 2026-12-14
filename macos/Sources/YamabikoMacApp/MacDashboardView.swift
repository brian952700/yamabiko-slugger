import Charts
import SwiftUI
import TsubasaCore
import YamabikoShared

struct MacDashboardView: View {
    @Environment(MacAppState.self) private var state
    @Environment(\.colorScheme) private var colorScheme

    let switchToNodes: () -> Void

    private var accent: Color {
        state.currentLine.accentColor(for: colorScheme)
    }

    var body: some View {
        ScrollView {
            VStack(spacing: 14) {
                headerBar
                heroCard
                modeControlCard
                HStack(alignment: .top, spacing: 14) {
                    scorecardCard
                    throughputChartCard
                }
                metricsGrid
                tracksCard
            }
            .padding(20)
        }
    }

    private var headerBar: some View {
        HStack {
            Text("运行看板")
                .font(.title2.weight(.bold))
            Spacer()
            Button {
                let next: AppearancePreference
                switch state.config.look.appearance {
                case .system: next = (colorScheme == .dark ? .light : .dark)
                case .light: next = .dark
                case .dark: next = .light
                }
                state.setAppearance(next)
            } label: {
                Image(systemName: colorScheme == .dark ? "sun.max.fill" : "moon.fill")
                    .font(.body)
                    .frame(width: 30, height: 30)
                    .background(.ultraThinMaterial, in: Circle())
            }
            .buttonStyle(.plain)
            .help("切换浅色与深色模式")
        }
    }

    // MARK: - 1. Hero Card

    private var heroCard: some View {
        HStack(spacing: 16) {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 8) {
                    Text(state.activeNode?.name ?? "尚未添加节点")
                        .font(.title3.weight(.bold))
                    statusPill
                }
                Text(state.activeNode?.server ?? "前往「节点」导入 tsubasa:// 链接或手动添加")
                    .font(.footnote.monospaced())
                    .foregroundStyle(.secondary)

                if let node = state.activeNode {
                    HStack(spacing: 6) {
                        chip(node.obfsDisplayName, highlighted: true)
                        if node.paths > 1 { chip("\(node.paths) 路并发", highlighted: false) }
                        if !node.portHop.isEmpty { chip("端口跳跃", highlighted: false) }
                        if !node.tcpSNI.isEmpty { chip("TLS 回落", highlighted: false) }
                    }
                    .padding(.top, 2)
                }
            }

            Spacer()

            Button {
                if state.activeNode == nil && !state.isConnected {
                    switchToNodes()
                } else {
                    Task { await state.toggleConnection() }
                }
            } label: {
                HStack(spacing: 8) {
                    if state.isBusy {
                        ProgressView().scaleEffect(0.75)
                    } else {
                        Image(systemName: state.isConnected ? "stop.circle.fill" : (state.activeNode != nil ? "bolt.fill" : "plus.circle.fill"))
                    }
                    Text(state.isConnected ? "断开连接" : (state.activeNode != nil ? "连接" : "添加节点"))
                        .font(.headline)
                }
                .padding(.horizontal, 24)
                .frame(height: 44)
                .foregroundStyle(state.isConnected ? Color.red : Color.white)
                .background(
                    Capsule(style: .continuous)
                        .fill(state.isConnected ? Color.red.opacity(0.14) : accent)
                )
            }
            .buttonStyle(.plain)
            .disabled(state.isBusy)
        }
        .macCard()
    }

    private var statusPill: some View {
        let color: Color = state.isConnected ? .green : .secondary
        return HStack(spacing: 5) {
            Circle().fill(color).frame(width: 7, height: 7)
            Text(state.isConnected ? "已连接" : "未连接")
                .font(.caption.weight(.semibold))
                .foregroundStyle(color)
        }
        .padding(.horizontal, 9)
        .padding(.vertical, 3)
        .background(Capsule().fill(color.opacity(0.14)))
    }

    private func chip(_ text: String, highlighted: Bool) -> some View {
        Text(text)
            .font(.caption2.weight(.semibold))
            .foregroundStyle(highlighted ? accent : .secondary)
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(Capsule().fill(highlighted ? accent.opacity(0.14) : Color(nsColor: .controlBackgroundColor)))
    }

    // MARK: - 2. Proxy vs Global TUN Mode Strip

    private var modeControlCard: some View {
        HStack(spacing: 16) {
            VStack(alignment: .leading, spacing: 3) {
                Text("流量模式")
                    .font(.subheadline.weight(.semibold))
                Text(state.prefs.routingMode.subtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Picker("", selection: Binding(
                get: { state.prefs.routingMode },
                set: { mode in Task { await state.switchRoutingMode(mode) } }
            )) {
                ForEach(MacRoutingMode.allCases, id: \.self) { m in
                    Text(m.title).tag(m)
                }
            }
            .pickerStyle(.segmented)
            .frame(width: 190)

            Spacer()

            if state.prefs.routingMode == .proxy {
                HStack(spacing: 10) {
                    Text("SOCKS5 :\(state.prefs.socksPort) · HTTP :\(state.prefs.httpPort)")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)

                    Button("复制导出") {
                        state.copyToClipboard(state.cliExportCommand, toast: "已复制终端代理命令")
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)

                    Toggle("系统代理", isOn: Binding(
                        get: { state.systemProxyEnabled },
                        set: { state.setSystemProxy(enabled: $0) }
                    ))
                    .toggleStyle(.switch)
                    .controlSize(.small)
                    .disabled(!state.isConnected)
                }
            } else {
                HStack(spacing: 6) {
                    Image(systemName: "network.badge.shield.half.filled")
                        .foregroundStyle(accent)
                    Text(state.utunName.isEmpty ? "虚拟网卡待命" : "全局接管中（\(state.utunName)）")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                }
            }
        }
        .macCard()
    }

    // MARK: - 3. Scorecard & Swift Charts Throughput

    private var scorecardCard: some View {
        let sc = state.scorecard
        let gradeColor: Color = !sc.hasSamples ? .secondary : (sc.score >= 75 ? .green : (sc.score >= 40 ? .orange : .red))

        return VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("抗丢包成效").font(.subheadline.weight(.semibold))
                Spacer()
                Text(sc.hasSamples ? sc.modeText : "未连接")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
            }

            HStack(spacing: 8) {
                scoreBox("公网丢包", sc.hasSamples ? String(format: "%.2f%%", sc.rawLossPct) : "--", "恢复前", tinted: false)
                scoreBox("FEC 补回", sc.hasSamples ? (sc.maskedPct >= 99.95 ? "100%" : String(format: "%.1f%%", sc.maskedPct)) : "--", "\(Formatters.compactCount(sc.recoveredCount)) 包", tinted: false)
                scoreBox("应用层残余", sc.hasSamples ? String(format: "%.2f%%", sc.residualLossPct) : "--", "目标 ≤ 0.1%", tinted: sc.hasSamples && sc.residualLossPct <= 0.15)
            }

            HStack(spacing: 10) {
                Text(sc.hasSamples ? sc.grade : "-")
                    .font(.subheadline.weight(.bold))
                    .foregroundStyle(gradeColor)
                    .frame(width: 24, height: 24)
                    .background(RoundedRectangle(cornerRadius: 6).fill(gradeColor.opacity(0.15)))
                Text(sc.hasSamples ? "\(sc.score) 分" : "-- 分")
                    .font(.subheadline.weight(.bold).monospacedDigit())
                Spacer()
                Text(sc.hasSamples ? "\(sc.verdict) · 抖动 +\(Int(sc.jitterMs.rounded())) ms" : "连接后实时评估")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
            .background(RoundedRectangle(cornerRadius: 10).fill(Color(nsColor: .controlBackgroundColor)))
        }
        .frame(maxWidth: .infinity)
        .macCard()
    }

    private func scoreBox(_ title: String, _ val: String, _ sub: String, tinted: Bool) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title).font(.caption2).foregroundStyle(.secondary)
            Text(val).font(.headline.weight(.bold).monospacedDigit()).foregroundStyle(tinted ? Color.green : Color.primary)
            Text(sub).font(.caption2.monospacedDigit()).foregroundStyle(.tertiary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(9)
        .background(RoundedRectangle(cornerRadius: 10).fill(tinted ? Color.green.opacity(0.12) : Color(nsColor: .controlBackgroundColor)))
    }

    private struct IndexedPoint: Identifiable {
        let id: Int
        let slot: Int
        let down: Double
        let up: Double
    }

    private var throughputChartCard: some View {
        let maxSlots = 45
        let history = state.throughputHistory
        let startSlot = max(0, maxSlots - history.count)
        let indexed = history.enumerated().map { idx, pt in
            IndexedPoint(id: startSlot + idx, slot: startSlot + idx, down: max(0, pt.downMbps), up: max(0, pt.upMbps))
        }
        let peak = indexed.reduce(0.0) { max($0, max($1.down, $1.up)) }
        let yMax = Formatters.niceCeiling(peak)

        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("实时速率").font(.subheadline.weight(.semibold))
                Spacer()
                HStack(spacing: 12) {
                    Label(Formatters.speedMbps(state.currentDownMbps), systemImage: "arrow.down")
                        .font(.caption.weight(.semibold).monospacedDigit())
                        .foregroundStyle(accent)
                    Label(Formatters.speedMbps(state.currentUpMbps), systemImage: "arrow.up")
                        .font(.caption.weight(.medium).monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }

            if indexed.count >= 2 {
                Chart(indexed) { pt in
                    AreaMark(
                        x: .value("时间", pt.slot),
                        yStart: .value("基线", 0.0),
                        yEnd: .value("下行", pt.down)
                    )
                    .interpolationMethod(.monotone)
                    .foregroundStyle(LinearGradient(colors: [accent.opacity(0.28), accent.opacity(0.01)], startPoint: .top, endPoint: .bottom))

                    LineMark(x: .value("时间", pt.slot), y: .value("下行", pt.down), series: .value("方向", "下行"))
                        .interpolationMethod(.monotone)
                        .lineStyle(StrokeStyle(lineWidth: 2, lineCap: .round, lineJoin: .round))
                        .foregroundStyle(accent)

                    LineMark(x: .value("时间", pt.slot), y: .value("上行", pt.up), series: .value("方向", "上行"))
                        .interpolationMethod(.monotone)
                        .lineStyle(StrokeStyle(lineWidth: 1.25, lineCap: .round, dash: [4, 3]))
                        .foregroundStyle(.secondary.opacity(0.65))
                }
                .chartXScale(domain: 0...(maxSlots - 1))
                .chartYScale(domain: 0...yMax)
                .chartXAxis(.hidden)
                .chartYAxis {
                    AxisMarks(position: .trailing, values: [0, yMax / 2, yMax]) { val in
                        AxisGridLine(stroke: StrokeStyle(lineWidth: 0.5, dash: [2, 3])).foregroundStyle(.separator)
                        AxisValueLabel {
                            if let v = val.as(Double.self) {
                                Text(Formatters.axisSpeedLabel(v)).font(.caption2.monospacedDigit()).foregroundStyle(.tertiary)
                            }
                        }
                    }
                }
                .chartPlotStyle { $0.clipped() }
                .frame(height: 112)
            } else {
                RoundedRectangle(cornerRadius: 10)
                    .fill(Color(nsColor: .controlBackgroundColor))
                    .frame(height: 112)
                    .overlay {
                        Text(state.isConnected ? "正在采样实时吞吐…" : "连接后绘制实时吞吐曲线")
                            .font(.caption)
                            .foregroundStyle(.tertiary)
                    }
            }
        }
        .frame(maxWidth: .infinity)
        .macCard()
    }

    // MARK: - 4. Metrics & Multi-Path Tracks

    private var metricsGrid: some View {
        let st = state.telemetry?.stats
        let running = state.isConnected && state.telemetry?.running == true
        let curRtt = running ? ((st?.rttMs ?? 0) > 0 ? st!.rttMs : (st?.minRttMs ?? 0)) : 0
        let minRtt = running ? (st?.minRttMs ?? 0) : 0

        return LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 12), count: 4), spacing: 12) {
            tile("当前延迟", Formatters.rtt(curRtt), minRtt > 0 ? "最低 \(Formatters.rtt(minRtt))" : "等待测速…")
            tile("传输通道", running ? (state.telemetry?.transport.uppercased() ?? "--") : "--", (running && (st?.maxWire ?? 0) > 0) ? "PMTU \(st!.maxWire) B" : "PMTU -- B")
            tile("累计下行", running ? Formatters.bytes(st?.bytesDown ?? 0) : "0 B", running ? "交付 \(Formatters.compactCount(st?.delivered ?? 0)) 包" : "未运行")
            tile("累计上行", running ? Formatters.bytes(st?.bytesUp ?? 0) : "0 B", running ? "运行 \(Formatters.duration(state.telemetry?.uptimeSeconds ?? 0))" : "未运行")
        }
    }

    private func tile(_ title: String, _ value: String, _ sub: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.caption).foregroundStyle(.secondary)
            Text(value).font(.title3.weight(.bold).monospacedDigit()).lineLimit(1)
            Text(sub).font(.caption2.monospacedDigit()).foregroundStyle(.tertiary).lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .macCard()
    }

    private var tracksCard: some View {
        let paths = state.telemetry?.paths ?? []
        let activeCount = paths.filter { $0.active && !$0.dead }.count
        let maxRtt = max(200, paths.map(\.rttMs).max() ?? 200)

        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("多路径轨道").font(.subheadline.weight(.semibold))
                Spacer()
                Text(paths.isEmpty ? (state.isConnected ? "单路径" : "未运行") : "\(activeCount)/\(paths.count) 条活跃")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
            }

            if paths.isEmpty {
                Text(state.isConnected ? "当前为单路径连接" : "连接后展示各路径实时延迟与丢包")
                    .font(.caption)
                    .foregroundStyle(.tertiary)
                    .frame(maxWidth: .infinity, alignment: .center)
                    .padding(.vertical, 12)
            } else {
                VStack(spacing: 8) {
                    ForEach(Array(paths.enumerated()), id: \.element.id) { idx, path in
                        let color: Color = path.dead ? .red : (path.active ? .green : .secondary)
                        let status = path.dead ? "离线" : (path.active ? "活跃" : "待命")
                        let pct: CGFloat = path.rttMs > 0 ? min(1.0, max(0.15, 1.0 - CGFloat(path.rttMs) / (CGFloat(maxRtt) * 1.4))) : 0.25
                        let lossTxt = path.loss.map { String(format: "%.1f%%", $0 * 100.0) } ?? "--"

                        HStack(spacing: 10) {
                            Text("轨道 \(idx + 1)").font(.caption.weight(.semibold).monospacedDigit()).frame(width: 50, alignment: .leading)
                            HStack(spacing: 4) {
                                Circle().fill(color).frame(width: 6, height: 6)
                                Text(status).font(.caption.weight(.semibold)).foregroundStyle(color)
                            }.frame(width: 48, alignment: .leading)
                            GeometryReader { geo in
                                ZStack(alignment: .leading) {
                                    Capsule().fill(Color(nsColor: .controlBackgroundColor))
                                    Capsule().fill(color.opacity(0.85)).frame(width: geo.size.width * pct)
                                }
                            }.frame(height: 6)
                            Text(Formatters.rtt(Double(path.rttMs))).font(.caption.weight(.semibold).monospacedDigit()).frame(width: 56, alignment: .trailing)
                            Text(lossTxt).font(.caption.monospacedDigit()).foregroundStyle(.secondary).frame(width: 44, alignment: .trailing)
                        }
                    }
                }
            }
        }
        .macCard()
    }
}

extension View {
    func macCard() -> some View {
        self
            .padding(16)
            .background(
                RoundedRectangle(cornerRadius: 16, style: .continuous)
                    .fill(Color(nsColor: .underPageBackgroundColor).opacity(0.75))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 16, style: .continuous)
                    .strokeBorder(Color(nsColor: .separatorColor).opacity(0.45), lineWidth: 0.5)
            )
    }
}
