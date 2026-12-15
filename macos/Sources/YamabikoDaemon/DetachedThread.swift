import Darwin
import Foundation

private final class DetachedThreadBox: @unchecked Sendable {
    let body: @Sendable () -> Void
    init(_ body: @escaping @Sendable () -> Void) {
        self.body = body
    }
}

private func detachedThreadTrampoline(_ raw: UnsafeMutableRawPointer) -> UnsafeMutableRawPointer? {
    let box = Unmanaged<DetachedThreadBox>.fromOpaque(raw).takeRetainedValue()
    autoreleasepool {
        box.body()
    }
    return nil
}

/// Spawns a detached POSIX pthread completely outside libdispatch's 64-thread root pool
/// so long-lived blocking socket I/O can never starve GCD queues (`utun`, UDP I/O, timers, control).
@discardableResult
func spawnDetachedThread(stackSize: Int = 256 * 1024, body: @escaping @Sendable () -> Void) -> Bool {
    var attr = pthread_attr_t()
    guard pthread_attr_init(&attr) == 0 else { return false }
    defer { pthread_attr_destroy(&attr) }

    _ = pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED)
    let effStack = max(Int(PTHREAD_STACK_MIN), stackSize)
    _ = pthread_attr_setstacksize(&attr, effStack)

    let box = DetachedThreadBox(body)
    let ptr = Unmanaged.passRetained(box).toOpaque()
    var tid: pthread_t?
    let rc = pthread_create(&tid, &attr, detachedThreadTrampoline, ptr)
    if rc != 0 {
        Unmanaged<DetachedThreadBox>.fromOpaque(ptr).release()
        return false
    }
    return true
}
