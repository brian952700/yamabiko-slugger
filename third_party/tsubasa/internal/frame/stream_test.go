// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package frame

import (
	"bytes"
	"testing"
)

func TestStreamFrameRoundTrip(t *testing.T) {
	data := []byte("stream layer packet")
	b, err := BuildStream(0xA1B2C3D4, data, 64)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 64 {
		t.Fatalf("padded to %d, want 64", len(b))
	}
	f, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if f.Type != TypeStream || f.Token != 0xA1B2C3D4 || !bytes.Equal(f.Data, data) {
		t.Fatalf("got %+v", f)
	}
	for n := 0; n < StreamHdr+len(data); n++ {
		if _, err := Parse(b[:n]); err == nil {
			t.Fatalf("a frame cut to %d bytes parsed", n)
		}
	}
}
