import Darwin
import Foundation
import TsubasaCore

let args = CommandLine.arguments
if args.contains("--version") || args.contains("-v") {
    print("YamabikoDaemon \(TsubasaEngine.engineVersion)")
    exit(0)
}

var controlPort: UInt16 = 19301
if let idx = args.firstIndex(of: "--port"), idx + 1 < args.count, let p = UInt16(args[idx + 1]) {
    controlPort = p
}

// Ignore SIGPIPE globally so closed proxy sockets never kill the daemon.
signal(SIGPIPE, SIG_IGN)

// Tighten LaunchDaemon log file permissions if running as root (prevent world-readable logs).
if geteuid() == 0 {
    let logPath = "/var/log/yamabiko-daemon.log"
    var st = stat()
    if Darwin.lstat(logPath, &st) == 0 && (st.st_mode & S_IFMT) == S_IFREG {
        _ = Darwin.chmod(logPath, mode_t(0o640))
    }
}

// Raise file descriptor limit from macOS LaunchDaemon's default 256 so parallel
// browser & speed-test streams never hit EMFILE (errno=24).
var nofileLimit = rlimit()
if getrlimit(RLIMIT_NOFILE, &nofileLimit) == 0 {
    let target: rlim_t = min(nofileLimit.rlim_max, 8192)
    if nofileLimit.rlim_cur < target {
        nofileLimit.rlim_cur = target
        _ = setrlimit(RLIMIT_NOFILE, &nofileLimit)
    }
}

let controller = DaemonController()
let server = ControlHTTPServer(controller: controller, port: controlPort)

let sigQueue = DispatchQueue(label: "com.yamabiko.daemon.signals")
var sigSources: [DispatchSourceSignal] = []
for sig in [SIGINT, SIGTERM] {
    signal(sig, SIG_IGN)
    let src = DispatchSource.makeSignalSource(signal: sig, queue: sigQueue)
    src.setEventHandler {
        // Hard watchdog so SIGTERM during macOS shutdown/upgrade can never cause a shutdown stall.
        DispatchQueue.global(qos: .userInteractive).asyncAfter(deadline: .now() + 3.0) {
            _exit(0)
        }
        controller.disconnect()
        FakeTCPTransport.cleanupAllActive()
        server.stop()
        exit(0)
    }
    src.resume()
    sigSources.append(src)
}

do {
    try server.start()
    fputs("YamabikoDaemon \(TsubasaEngine.engineVersion) listening on 127.0.0.1:\(controlPort)\n", stderr)
    dispatchMain()
} catch {
    fputs("YamabikoDaemon fatal: \(error.localizedDescription)\n", stderr)
    exit(1)
}
