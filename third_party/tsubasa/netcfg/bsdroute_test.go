// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package netcfg

import (
	"testing"
)

func TestPFState(t *testing.T) {
	info := "Status: Enabled for 0 days 01:02:03           Debug: Urgent\n\nState Table   Total   Rate\n"
	if en, anchor, empty := pfState(info, "nat-anchor \"tsubasa\" all\n", "pass all flags S/SA keep state\n"); !en || !anchor || empty {
		t.Errorf("in use with the anchor: %v %v %v", en, anchor, empty)
	}
	if en, anchor, empty := pfState("Status: Disabled for 0 days\n", "", ""); en || anchor || !empty {
		t.Errorf("off and empty: %v %v %v", en, anchor, empty)
	}
	if got := pfGatewayRules("10.9.0.0/24", "vtnet0"); got != "nat on vtnet0 inet from 10.9.0.0/24 to any -> (vtnet0)\n" {
		t.Errorf("rules %q", got)
	}
}
