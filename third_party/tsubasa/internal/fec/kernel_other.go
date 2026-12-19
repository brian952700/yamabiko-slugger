// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build (!amd64 && !arm64) || purego

package fec

// No kernels here: the table of products does the work.
var kernels []kernel
