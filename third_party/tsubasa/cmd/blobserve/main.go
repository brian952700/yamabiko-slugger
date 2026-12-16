// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Command blobserve is a throwaway HTTP sink for proxy throughput/latency tests.
//
//	GET /blob?mb=N   streams N MiB of zeros (Content-Length set) — bulk download
//	GET /blob?kb=N   N KiB of zeros — an object the size of a web page's parts
//	GET /tiny        returns 3 bytes — a tiny request for latency-under-load
//
// It exists so the same `curl --socks5-hostname ... http://SINK/blob` command can
// measure every proxy uniformly. Bind it to a reachable local IP and kill when done.
package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"time"
)

const maxBlobMiB = 4096

func main() {
	addr := flag.String("listen", "127.0.0.1:18080", "HTTP listen address")
	flag.Parse()

	buf := make([]byte, 256<<10) // 256 KiB of zeros, reused

	mux := http.NewServeMux()
	mux.HandleFunc("/tiny", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Length", "3")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/blob", func(w http.ResponseWriter, r *http.Request) {
		mb := 100
		if raw := r.URL.Query().Get("mb"); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n <= 0 || n > maxBlobMiB {
				http.Error(w, fmt.Sprintf("mb must be in 1..%d", maxBlobMiB), http.StatusBadRequest)
				return
			}
			mb = n
		}
		if mb <= 0 {
			mb = 100
		}
		total := int64(mb) << 20
		if raw := r.URL.Query().Get("kb"); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n <= 0 || n > maxBlobMiB<<10 {
				http.Error(w, fmt.Sprintf("kb must be in 1..%d", maxBlobMiB<<10), http.StatusBadRequest)
				return
			}
			total = int64(n) << 10
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(total, 10))
		w.WriteHeader(http.StatusOK)
		for total > 0 {
			n := int64(len(buf))
			if n > total {
				n = total
			}
			m, err := w.Write(buf[:n])
			if err != nil {
				return
			}
			if m == 0 {
				return
			}
			total -= int64(m)
		}
	})

	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatalf("blobserve: listen %s: %v", *addr, err)
	}
	log.Printf("blobserve: http sink on %s (/blob?mb=N, /blob?kb=N, /tiny)", *addr)
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	log.Fatal(srv.Serve(ln))
}
