package model

import "testing"

func TestNormalizeFlowBidirectional(t *testing.T) {
	raw := FlowTuple{
		SrcIP:   "10.0.0.2",
		DstIP:   "10.0.0.1",
		SrcPort: 5555,
		DstPort: 80,
		Proto:   "TCP",
	}
	key, dir := NormalizeFlow(raw)
	if key.A.IP != "10.0.0.1" || key.B.IP != "10.0.0.2" {
		t.Fatalf("unexpected endpoints %+v", key)
	}
	if dir != DirBtoA {
		t.Fatalf("expected direction BtoA got %v", dir)
	}
}
