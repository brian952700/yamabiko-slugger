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

let controller = DaemonController()
let server = ControlHTTPServer(controller: controller, port: controlPort)

let sigQueue = DispatchQueue(label: "com.yamabiko.daemon.signals")
var sigSources: [DispatchSourceSignal] = []
for sig in [SIGINT, SIGTERM] {
    signal(sig, SIG_IGN)
    let src = DispatchSource.makeSignalSource(signal: sig, queue: sigQueue)
    src.setEventHandler {
        controller.disconnect()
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
