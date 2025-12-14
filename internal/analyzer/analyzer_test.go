package analyzer

import (
	"testing"
	"time"

	"vpn-detector/internal/config"
	"vpn-detector/internal/model"
	"vpn-detector/internal/target"
)

func TestAnalyzerScoresSignals(t *testing.T) {
	cfg := config.Default()
	manager := target.New(cfg.Analysis, cfg.Threshold)
	an := New(cfg, manager)

	state := &model.FlowState{
		Flow: model.FlowKeyNormalized{
			A:     model.Endpoint{IP: "10.0.0.1", Port: 12345},
			B:     model.Endpoint{IP: "10.0.0.2", Port: 80},
			Proto: "TCP",
		},
		FirstSeen:   time.Now(),
		LastSeen:    time.Now().Add(3 * time.Second),
		PacketCount: 6,
		Dir: [2]model.DirectionStats{
			{TTLValues: []int{40, 30}, MSSValues: []int{1100, 1400}, TCPFingerprints: []string{"mss1460,sack,ts,ws64"}},
			{},
		},
		Fragments:         2,
		FragmentedPackets: 2,
		ICMPFragNeeded:    1,
		RTTs:              []time.Duration{150 * time.Millisecond, 230 * time.Millisecond},
	}

	v := an.Evaluate(state)
	if v.Score <= cfg.Analysis.GlobalThresholdSuspicious {
		t.Fatalf("expected suspicious score got %f", v.Score)
	}
	found := map[string]bool{}
	for _, s := range v.Signals {
		found[s.Name] = true
	}
	for _, name := range []string{"ttl_initial_guess", "ttl_stability", "mss_low", "mss_instability", "mtu_blackhole_symptoms", "ip_fragmentation_rate", "synack_rtt_high", "synack_rtt_jitter", "tcp_options_fingerprint_rare"} {
		if !found[name] {
			t.Fatalf("missing signal %s", name)
		}
	}
}

func TestAnalyzerUDPTunnel(t *testing.T) {
	cfg := config.Default()
	manager := target.New(cfg.Analysis, cfg.Threshold)
	an := New(cfg, manager)
	now := time.Now()
	state := &model.FlowState{
		Flow: model.FlowKeyNormalized{
			A:     model.Endpoint{IP: "1.1.1.1", Port: 5555},
			B:     model.Endpoint{IP: "2.2.2.2", Port: 443},
			Proto: "UDP",
		},
		FirstSeen:   now,
		LastSeen:    now.Add(25 * time.Second),
		PacketCount: 10,
		Dir: [2]model.DirectionStats{
			{
				Packets:       6,
				Bytes:         540,
				SmallPackets:  6,
				UDPTimestamps: []time.Time{now, now.Add(2 * time.Second), now.Add(4 * time.Second), now.Add(6 * time.Second)},
			},
			{
				Packets:       4,
				Bytes:         360,
				SmallPackets:  3,
				UDPTimestamps: []time.Time{now.Add(time.Second), now.Add(3 * time.Second)},
				PayloadPrefix: []byte{0xc0, 0x00, 0x00, 0x01, 0x01},
			},
		},
	}
	cfg.MinimalDPI = true
	cfg.MinimalDPIOpenVPN = true
	an = New(cfg, manager)
	v := an.Evaluate(state)
	var foundUDP, foundQUIC bool
	for _, s := range v.Signals {
		if s.Name == "udp_tunnel_candidate" {
			foundUDP = true
		}
		if s.Name == "known_quic_exclusion" {
			foundQUIC = true
		}
	}
	if !foundUDP {
		t.Fatalf("expected udp tunnel signal")
	}
	if !foundQUIC {
		t.Fatalf("expected quic exclusion signal")
	}
}

func TestUDPRegularityScore(t *testing.T) {
	now := time.Now()
	ts := []time.Time{now, now.Add(1 * time.Second), now.Add(2 * time.Second), now.Add(3 * time.Second)}
	score := udpRegularity(ts)
	if score < 0.8 {
		t.Fatalf("expected high regularity got %.2f", score)
	}
}
