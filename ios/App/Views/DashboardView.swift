import Charts
import NetworkExtension
import SwiftUI
import TsubasaCore
import YamabikoShared

struct DashboardView: View {
    @Environment(VPNManager.self) private var vpn
    @Environment(\.colorScheme) private var colorScheme

    let switchToNodes: () -> Void
    @State private var hapticCount = 0

    private var accent: Color {
        vpn.currentLine.accentColor(for: colorScheme)
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 14) {
                    if vpn.isExtensionSilent {
                        extensionSilentBanner
                    }
                    if let problem = vpn.lastDisconnectProblem, !vpn.isConnectedOrConnecting {
                        disconnectProblemBanner(problem)
                    }
                    heroCard
                    routingPolicyCard
                    scorecardCard
                    throughputChartCard
                    metricsGrid
                    tracksCard
                }
                .padding(.horizontal, 16)
                .padding(.top, 8)
                .padding(.bottom, 28)
            }
            .background(Color(uiColor: .systemGroupedBackground))
            .navigationTitle("Yamabiko")
            .navigationBarTitleDisplayMode(.large)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        let next: AppearancePreference
                        switch vpn.config.look.appearance {
                        case .system: next = (colorScheme == .dark ? .light : .dark)
                        case .light: next = .dark
                        case .dark: next = .light
                        }
                        vpn.setAppearance(next)
                    } label: {
                        Image(systemName: colorScheme == .dark ? "sun.max.fill" : "moon.fill")
                            .font(.body.weight(.medium))
                    }
                    .accessibilityLabel("切换浅色与深色模式")
                }
            }
            .sensoryFeedback(.impact(flexibility: .soft), trigger: hapticCount)
        }
    }

    // MARK: - Diagnostic Banners (Extension IPC Silence / Unexpected Disconnect)

    private var extensionSilentBanner: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
                .font(.subheadline)
                .padding(.top, 2)
            VStack(alignment: .leading, spacing: 3) {
                Text("隧道扩展未响应 IPC")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.primary)
                Text("隧道可能仍在运行，但主应用无法读取状态。若通过 TrollStore 安装未签名 IPA，请确认使用 v3.3.0+（包含 application-identifier 与 team-identifier 权限签名）。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: 0)
        }
        .yamabikoContentCard()
    }

    private func disconnectProblemBanner(_ message: String) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: "xmark.octagon.fill")
                .foregroundStyle(.red)
                .font(.subheadline)
                .padding(.top, 2)
            VStack(alignment: .leading, spacing: 3) {
                Text("上次连接异常中断")
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.primary)
                Text(message)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: 4)
            Button {
                vpn.lastDisconnectProblem = nil
            } label: {
                Image(systemName: "xmark")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
            }
            .buttonStyle(.plain)
        }
        .yamabikoContentCard()
    }

    // MARK: - 1. Hero Connection Card

    private var heroCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .top) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(vpn.activeNode?.name ?? "尚未添加节点")
                        .font(.title3.weight(.bold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)

                    Text(vpn.activeNode?.server ?? "前往「节点」导入链接或手动添加")
                        .font(.footnote.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }

                Spacer(minLength: 8)

                statusBadge
            }

            if let node = vpn.activeNode {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        capabilityChip(node.obfsDisplayName, highlighted: true)
                        if vpn.telemetry?.pqSecured == true {
                            capabilityChip("ML-KEM-768", highlighted: true)
                        } else if node.pqEnabled {
                            capabilityChip("PQ", highlighted: false)
                        }
                        if node.paths > 1 {
                            capabilityChip("\(node.paths) 路并发", highlighted: false)
                        }
                        if !node.portHop.isEmpty {
                            capabilityChip("端口跳跃", highlighted: false)
                        }
                        if !node.tcpSNI.isEmpty {
                            capabilityChip("TLS 回落", highlighted: false)
                        }
                    }
                }
            }

            Button {
                hapticCount += 1
                if vpn.activeNode == nil && !vpn.isConnectedOrConnecting {
                    switchToNodes()
                } else {
                    Task { await vpn.toggleConnection() }
                }
            } label: {
                HStack(spacing: 8) {
                    if vpn.isBusy || vpn.vpnStatus == .connecting || vpn.vpnStatus == .reasserting {
                        ProgressView()
                            .tint(vpn.isConnectedOrConnecting ? .red : .white)
                            .scaleEffect(0.9)
                    } else {
                        Image(systemName: heroButtonIcon)
                            .font(.body.weight(.semibold))
                    }
                    Text(heroButtonTitle)
                        .font(.headline)
                }
                .frame(maxWidth: .infinity)
                .frame(height: 50)
                .foregroundStyle(vpn.isConnectedOrConnecting ? Color.red : Color.white)
                .background(
                    Capsule(style: .continuous)
                        .fill(vpn.isConnectedOrConnecting ? Color.red.opacity(0.14) : accent)
                )
            }
            .buttonStyle(.plain)
            .disabled(vpn.isBusy)
        }
        .yamabikoContentCard()
    }

    private var heroButtonTitle: String {
        if vpn.isConnectedOrConnecting { return "断开连接" }
        return vpn.activeNode != nil ? "连接" : "添加节点"
    }

    private var routingPolicyCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("分流策略")
                    .font(.subheadline.weight(.semibold))
                Spacer()
                Text(vpn.config.routingPolicy.title)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(.secondary)
            }
            Picker("分流策略", selection: Binding(
                get: { vpn.config.routingPolicy },
                set: { policy in
                    hapticCount += 1
                    Task { await vpn.setRoutingPolicy(policy) }
                }
            )) {
                ForEach(RoutingPolicy.allCases, id: \.self) { policy in
                    Text(policy.title).tag(policy)
                }
            }
            .pickerStyle(.segmented)
            .disabled(vpn.isBusy)

            Text(vpn.config.routingPolicy.subtitle)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .yamabikoContentCard()
    }

    private var heroButtonIcon: String {
        if vpn.isConnectedOrConnecting { return "stop.circle.fill" }
        return vpn.activeNode != nil ? "bolt.fill" : "plus.circle.fill"
    }

    private var statusBadge: some View {
        let color: Color
        switch vpn.vpnStatus {
        case .connected: color = .green
        case .connecting, .reasserting: color = .orange
        default: color = .secondary
        }
        return HStack(spacing: 5) {
            Circle()
                .fill(color)
                .frame(width: 7, height: 7)
            Text(vpn.statusLabel)
                .font(.caption.weight(.semibold))
                .foregroundStyle(color)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 5)
        .background(Capsule().fill(color.opacity(0.14)))
    }

    private func capabilityChip(_ text: String, highlighted: Bool) -> some View {
        Text(text)
            .font(.caption2.weight(.semibold))
            .foregroundStyle(highlighted ? accent : .secondary)
            .padding(.horizontal, 9)
            .padding(.vertical, 4)
            .background(
                Capsule().fill(highlighted ? accent.opacity(0.14) : Color(uiColor: .tertiarySystemGroupedBackground))
            )
    }

    // MARK: - 2. FEC Anti-Loss Scorecard Card

    private var scorecardCard: some View {
        let sc = vpn.scorecard
        let gradeColor: Color = {
            if !sc.hasSamples { return .secondary }
            if sc.score >= 75 { return .green }
            if sc.score >= 40 { return .orange }
            return .red
        }()

        return VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("抗丢包成效")
                    .font(.subheadline.weight(.semibold))
                Spacer()
                Text(sc.hasSamples ? sc.modeText : "未连接")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
            }

            HStack(spacing: 8) {
                scoreMetricBox(
                    label: "公网丢包",
                    value: sc.hasSamples ? String(format: "%.2f%%", sc.rawLossPct) : "--",
                    sub: "下行恢复前",
                    tinted: false
                )
                scoreMetricBox(
                    label: "FEC 补回",
                    value: sc.hasSamples
                        ? (sc.maskedPct >= 99.95 ? "100%" : String(format: "%.1f%%", sc.maskedPct))
                        : "--",
                    sub: sc.hasSamples ? "\(Formatters.compactCount(sc.recoveredCount)) 包" : "0 包",
                    tinted: false
                )
                scoreMetricBox(
                    label: "应用层残余",
                    value: sc.hasSamples ? String(format: "%.2f%%", sc.residualLossPct) : "--",
                    sub: "目标 ≤ 0.1%",
                    tinted: sc.hasSamples && sc.residualLossPct <= 0.15
                )
            }

            HStack(spacing: 10) {
                Text(sc.hasSamples ? sc.grade : "-")
                    .font(.subheadline.weight(.bold))
                    .foregroundStyle(gradeColor)
                    .frame(width: 26, height: 26)
                    .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(gradeColor.opacity(0.15)))

                Text(sc.hasSamples ? "\(sc.score) 分" : "-- 分")
                    .font(.subheadline.weight(.bold).monospacedDigit())

                Spacer()

                Text(sc.hasSamples ? "\(sc.verdict) · 抖动 +\(Int(sc.jitterMs.rounded())) ms" : "连接后实时评估链路质量")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 9)
            .background(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(Color(uiColor: .tertiarySystemGroupedBackground))
            )
        }
        .yamabikoContentCard()
    }

    private func scoreMetricBox(label: String, value: String, sub: String, tinted: Bool) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(label)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(1)
            Text(value)
                .font(.headline.weight(.bold).monospacedDigit())
                .foregroundStyle(tinted ? Color.green : Color.primary)
                .lineLimit(1)
                .minimumScaleFactor(0.75)
            Text(sub)
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.tertiary)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(10)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(tinted ? Color.green.opacity(0.12) : Color(uiColor: .tertiarySystemGroupedBackground))
        )
    }

    // MARK: - 3. Real-Time Throughput Sparkline (Native Swift Charts)

    private struct IndexedThroughputPoint: Identifiable {
        let id: Int
        let slot: Int
        let downMbps: Double
        let upMbps: Double
    }

    private func niceCeiling(_ peak: Double) -> Double {
        let padded = max(0.1, peak * 1.25)
        let steps: [Double] = [0.1, 0.2, 0.5, 1, 2, 5, 10, 20, 50, 100, 200, 500, 1000]
        for s in steps where padded <= s {
            return s
        }
        return ceil(padded / 100.0) * 100.0
    }

    private func axisSpeedLabel(_ mbps: Double) -> String {
        if mbps <= 0.0001 { return "0" }
        if mbps < 1.0 { return "\(Int((mbps * 1000.0).rounded()))K" }
        if mbps < 10.0 { return String(format: "%.1fM", mbps) }
        return "\(Int(mbps.rounded()))M"
    }

    private var throughputChartCard: some View {
        let maxSlots = 45
        let history = vpn.throughputHistory
        let startSlot = max(0, maxSlots - history.count)
        let indexed: [IndexedThroughputPoint] = history.enumerated().map { idx, pt in
            IndexedThroughputPoint(
                id: startSlot + idx,
                slot: startSlot + idx,
                downMbps: max(0, pt.downMbps),
                upMbps: max(0, pt.upMbps)
            )
        }
        let peak = indexed.reduce(0.0) { max($0, max($1.downMbps, $1.upMbps)) }
        let yMax = niceCeiling(peak)

        return VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .firstTextBaseline) {
                Text("实时速率")
                    .font(.subheadline.weight(.semibold))
                Spacer()
                HStack(spacing: 12) {
                    HStack(spacing: 3) {
                        Image(systemName: "arrow.down")
                            .font(.caption2.weight(.bold))
                        Text(Formatters.speedMbps(vpn.currentDownMbps))
                            .font(.caption.weight(.semibold).monospacedDigit())
                    }
                    .foregroundStyle(accent)

                    HStack(spacing: 3) {
                        Image(systemName: "arrow.up")
                            .font(.caption2.weight(.bold))
                        Text(Formatters.speedMbps(vpn.currentUpMbps))
                            .font(.caption.weight(.medium).monospacedDigit())
                    }
                    .foregroundStyle(.secondary)
                }
            }

            if indexed.count >= 2 {
                Chart(indexed) { pt in
                    AreaMark(
                        x: .value("时间", pt.slot),
                        yStart: .value("基线", 0.0),
                        yEnd: .value("下行", pt.downMbps)
                    )
                    .interpolationMethod(.monotone)
                    .foregroundStyle(
                        LinearGradient(
                            colors: [accent.opacity(0.28), accent.opacity(0.01)],
                            startPoint: .top,
                            endPoint: .bottom
                        )
                    )

                    LineMark(
                        x: .value("时间", pt.slot),
                        y: .value("下行", pt.downMbps),
                        series: .value("方向", "下行")
                    )
                    .interpolationMethod(.monotone)
                    .lineStyle(StrokeStyle(lineWidth: 2, lineCap: .round, lineJoin: .round))
                    .foregroundStyle(accent)

                    LineMark(
                        x: .value("时间", pt.slot),
                        y: .value("上行", pt.upMbps),
                        series: .value("方向", "上行")
                    )
                    .interpolationMethod(.monotone)
                    .lineStyle(StrokeStyle(lineWidth: 1.25, lineCap: .round, dash: [4, 3]))
                    .foregroundStyle(.secondary.opacity(0.65))
                }
                .chartXScale(domain: 0...(maxSlots - 1))
                .chartYScale(domain: 0...yMax)
                .chartXAxis(.hidden)
                .chartYAxis {
                    AxisMarks(position: .trailing, values: [0, yMax / 2, yMax]) { value in
                        AxisGridLine(stroke: StrokeStyle(lineWidth: 0.5, dash: [2, 3]))
                            .foregroundStyle(Color(uiColor: .separator).opacity(0.45))
                        AxisValueLabel {
                            if let v = value.as(Double.self) {
                                Text(axisSpeedLabel(v))
                                    .font(.caption2.monospacedDigit())
                                    .foregroundStyle(.tertiary)
                            }
                        }
                    }
                }
                .chartPlotStyle { plot in
                    plot.clipped()
                }
                .frame(height: 88)
            } else {
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(Color(uiColor: .tertiarySystemGroupedBackground))
                    .frame(height: 68)
                    .overlay {
                        Text(vpn.vpnStatus == .connected ? "正在采样实时吞吐…" : "连接后绘制实时吞吐曲线")
                            .font(.caption)
                            .foregroundStyle(.tertiary)
                    }
            }
        }
        .yamabikoContentCard()
    }

    // MARK: - 4. 2x2 Telemetry Grid

    private var metricsGrid: some View {
        let st = vpn.telemetry?.stats
        let running = vpn.telemetry?.running == true
        let curRtt = running ? ((st?.rttMs ?? 0) > 0 ? st!.rttMs : (st?.minRttMs ?? 0)) : 0
        let minRtt = running ? (st?.minRttMs ?? 0) : 0
        let transportText = running ? (vpn.telemetry?.transport.uppercased() ?? "--") : "--"
        let pmtuText = (running && (st?.maxWire ?? 0) > 0) ? "PMTU \(st!.maxWire) B" : "PMTU -- B"

        return LazyVGrid(columns: [GridItem(.flexible(), spacing: 12), GridItem(.flexible(), spacing: 12)], spacing: 12) {
            metricTile(
                title: "当前延迟",
                value: Formatters.rtt(curRtt),
                sub: minRtt > 0 ? "最低 \(Formatters.rtt(minRtt))" : "等待测速…"
            )
            metricTile(
                title: "传输通道",
                value: transportText,
                sub: pmtuText
            )
            metricTile(
                title: "累计下行",
                value: running ? Formatters.bytes(st?.bytesDown ?? 0) : "0 B",
                sub: running ? "交付 \(Formatters.compactCount(st?.delivered ?? 0)) 包" : "未运行"
            )
            metricTile(
                title: "累计上行",
                value: running ? Formatters.bytes(st?.bytesUp ?? 0) : "0 B",
                sub: running ? "运行 \(Formatters.duration(vpn.telemetry?.uptimeSeconds ?? 0))" : "未运行"
            )
        }
    }

    private func metricTile(title: String, value: String, sub: String) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(title)
                .font(.caption)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.title3.weight(.bold).monospacedDigit())
                .lineLimit(1)
                .minimumScaleFactor(0.75)
            Text(sub)
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.tertiary)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .yamabikoContentCard(cornerRadius: 18)
    }

    // MARK: - 5. Multi-Path Tracks Card

    private var tracksCard: some View {
        let paths = vpn.telemetry?.paths ?? []
        let activeCount = paths.filter { $0.active && !$0.dead }.count
        let maxRtt = max(200, paths.map(\.rttMs).max() ?? 200)

        return VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("多路径轨道")
                    .font(.subheadline.weight(.semibold))
                Spacer()
                Text(paths.isEmpty ? (vpn.telemetry?.running == true ? "单路径" : "未运行") : "\(activeCount)/\(paths.count) 条活跃")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
            }

            if paths.isEmpty {
                Text(vpn.telemetry?.running == true ? "当前为单路径连接" : "连接后展示各路径实时延迟与丢包")
                    .font(.caption)
                    .foregroundStyle(.tertiary)
                    .frame(maxWidth: .infinity, alignment: .center)
                    .padding(.vertical, 14)
            } else {
                VStack(spacing: 8) {
                    ForEach(Array(paths.enumerated()), id: \.element.id) { idx, path in
                        trackRow(index: idx, path: path, maxRtt: maxRtt)
                    }
                }
            }
        }
        .yamabikoContentCard()
    }

    private func trackRow(index: Int, path: PathStat, maxRtt: Int) -> some View {
        let stateColor: Color = path.dead ? .red : (path.active ? .green : .secondary)
        let stateText = path.dead ? "离线" : (path.active ? "活跃" : "待命")
        let barRatio: CGFloat = {
            guard path.rttMs > 0 else { return 0.25 }
            return min(1.0, max(0.15, 1.0 - CGFloat(path.rttMs) / (CGFloat(maxRtt) * 1.4)))
        }()
        let lossText = path.loss.map { String(format: "%.1f%%", $0 * 100.0) } ?? "--"

        return HStack(spacing: 8) {
            Text("轨道 \(index + 1)")
                .font(.caption.weight(.semibold).monospacedDigit())
                .frame(width: 46, alignment: .leading)

            HStack(spacing: 4) {
                Circle().fill(stateColor).frame(width: 6, height: 6)
                Text(stateText)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(stateColor)
            }
            .frame(width: 44, alignment: .leading)

            GeometryReader { geo in
                ZStack(alignment: .leading) {
                    Capsule().fill(Color(uiColor: .tertiarySystemGroupedBackground))
                    Capsule()
                        .fill(stateColor.opacity(0.85))
                        .frame(width: geo.size.width * barRatio)
                }
            }
            .frame(height: 6)

            Text(Formatters.rtt(Double(path.rttMs)))
                .font(.caption.weight(.semibold).monospacedDigit())
                .frame(width: 52, alignment: .trailing)

            Text(lossText)
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
                .frame(width: 40, alignment: .trailing)
        }
        .padding(.vertical, 2)
    }
}
