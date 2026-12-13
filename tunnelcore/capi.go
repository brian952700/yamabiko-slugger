//go:build cgo

package main

/*
#include <stdlib.h>
#include <stdint.h>

typedef void (*tsubasa_deliver_fn)(const void *data, int len);
typedef void (*tsubasa_log_fn)(const char *msg);

static inline void invoke_deliver(tsubasa_deliver_fn fn, const void *data, int len) {
    if (fn != NULL && data != NULL && len > 0) {
        fn(data, len);
    }
}

static inline void invoke_log(tsubasa_log_fn fn, const char *msg) {
    if (fn != NULL && msg != NULL) {
        fn(msg);
    }
}
*/
import "C"
import (
	"sync"
	"unsafe"
)

var (
	globalMu     sync.Mutex
	globalEngine = NewEngine()
)

//export TsubasaStart
func TsubasaStart(configJSON *C.char, deliverBatchCB C.tsubasa_deliver_fn, logCB C.tsubasa_log_fn) *C.char {
	globalMu.Lock()
	defer globalMu.Unlock()
	raw := C.GoString(configJSON)

	var deliver func([]byte)
	if deliverBatchCB != nil {
		deliver = func(batch []byte) {
			if len(batch) == 0 {
				return
			}
			C.invoke_deliver(deliverBatchCB, unsafe.Pointer(&batch[0]), C.int(len(batch)))
		}
	}

	var onLog func(string)
	if logCB != nil {
		onLog = func(line string) {
			cs := C.CString(line)
			C.invoke_log(logCB, cs)
			C.free(unsafe.Pointer(cs))
		}
	}

	if err := globalEngine.Start(raw, deliver, onLog); err != nil {
		return C.CString(err.Error())
	}
	return nil
}

//export TsubasaPushPacket
func TsubasaPushPacket(data unsafe.Pointer, length C.int) {
	if data == nil || length <= 0 {
		return
	}
	globalEngine.PushPacket(unsafe.Slice((*byte)(data), int(length)))
}

//export TsubasaPushBatch
func TsubasaPushBatch(data unsafe.Pointer, length C.int) {
	if data == nil || length <= 0 {
		return
	}
	globalEngine.PushBatch(unsafe.Slice((*byte)(data), int(length)))
}

//export TsubasaStop
func TsubasaStop() {
	globalMu.Lock()
	defer globalMu.Unlock()
	globalEngine.Stop()
}

//export TsubasaStatusJSON
func TsubasaStatusJSON() *C.char {
	return C.CString(globalEngine.StatusJSON())
}

//export TsubasaFreeString
func TsubasaFreeString(s *C.char) {
	if s != nil {
		C.free(unsafe.Pointer(s))
	}
}
