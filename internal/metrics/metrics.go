package metrics

import (
	"fmt"
	"net/http"
	"sort"
	"sync"
)

// Metrics keeps counters.
type Metrics struct {
	mu                  sync.Mutex
	verdicts            map[string]uint64
	signals             map[string]uint64
	scores              map[string]uint64
	flowsTotal          uint64
	flowsByProto        map[string]uint64
	errors              map[string]uint64
	udpTunnelCandidates uint64
	openvpnHits         uint64
}

// New creates metrics.
func New() *Metrics {
	return &Metrics{
		verdicts:     map[string]uint64{},
		signals:      map[string]uint64{},
		scores:       map[string]uint64{},
		errors:       map[string]uint64{},
		flowsByProto: map[string]uint64{},
	}
}

// IncVerdict increments verdict counter.
func (m *Metrics) IncVerdict(v string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.verdicts[v]++
	m.flowsTotal++
}

// IncFlowProto counts flows by proto.
func (m *Metrics) IncFlowProto(proto string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.flowsByProto[proto]++
}

// IncSignal increments signal counter.
func (m *Metrics) IncSignal(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.signals[name]++
}

// IncUDPTunnel increments tunnel candidate counter.
func (m *Metrics) IncUDPTunnel() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.udpTunnelCandidates++
}

// IncOpenVPNHit increments signature hits.
func (m *Metrics) IncOpenVPNHit() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.openvpnHits++
}

// ObserveScore buckets scores.
func (m *Metrics) ObserveScore(score float64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	bucket := bucketName(score)
	m.scores[bucket]++
}

// IncError increments error counter.
func (m *Metrics) IncError(stage string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.errors[stage]++
}

// RenderPrometheus renders counters.
func (m *Metrics) RenderPrometheus() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := "# HELP vpn_detector_checks_total Total flow verdicts\n# TYPE vpn_detector_checks_total counter\n"
	out += fmt.Sprintf("vpn_detector_checks_total %d\n", m.flowsTotal)
	out += "# HELP vpn_detector_flows_total Total flows by protocol\n# TYPE vpn_detector_flows_total counter\n"
	for _, p := range sortedKeys(m.flowsByProto) {
		out += fmt.Sprintf("vpn_detector_flows_total{proto=\"%s\"} %d\n", p, m.flowsByProto[p])
	}
	out += "# HELP vpn_detector_checks Verdict counts\n# TYPE vpn_detector_checks counter\n"
	verdictKeys := sortedKeys(m.verdicts)
	for _, v := range verdictKeys {
		out += fmt.Sprintf("vpn_detector_checks{verdict=\"%s\"} %d\n", v, m.verdicts[v])
	}
	out += "# HELP vpn_detector_signals_total Triggered signals\n# TYPE vpn_detector_signals_total counter\n"
	for _, k := range sortedKeys(m.signals) {
		out += fmt.Sprintf("vpn_detector_signals_total{name=\"%s\"} %d\n", k, m.signals[k])
	}
	out += "# HELP vpn_detector_score_hist Score histogram buckets\n# TYPE vpn_detector_score_hist histogram\n"
	buckets := []string{"0.5", "1", "2", "3", "4", "5", "6", "8", "10", "inf"}
	for _, b := range buckets {
		out += fmt.Sprintf("vpn_detector_score_hist_bucket{le=\"%s\"} %d\n", b, m.scores[b])
	}
	out += "# HELP vpn_detector_udp_tunnel_candidates_total UDP flows flagged as tunnel candidates\n# TYPE vpn_detector_udp_tunnel_candidates_total counter\n"
	out += fmt.Sprintf("vpn_detector_udp_tunnel_candidates_total %d\n", m.udpTunnelCandidates)
	out += "# HELP vpn_detector_openvpn_signature_hits_total OpenVPN UDP signature hits\n# TYPE vpn_detector_openvpn_signature_hits_total counter\n"
	out += fmt.Sprintf("vpn_detector_openvpn_signature_hits_total %d\n", m.openvpnHits)
	out += "# HELP vpn_detector_errors_total Errors by stage\n# TYPE vpn_detector_errors_total counter\n"
	for _, k := range sortedKeys(m.errors) {
		out += fmt.Sprintf("vpn_detector_errors_total{stage=\"%s\"} %d\n", k, m.errors[k])
	}
	return out
}

// Handler returns HTTP handler for metrics.
func (m *Metrics) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = w.Write([]byte(m.RenderPrometheus()))
	})
}

func bucketName(score float64) string {
	switch {
	case score <= 0.5:
		return "0.5"
	case score <= 1:
		return "1"
	case score <= 2:
		return "2"
	case score <= 3:
		return "3"
	case score <= 4:
		return "4"
	case score <= 5:
		return "5"
	case score <= 6:
		return "6"
	case score <= 8:
		return "8"
	case score <= 10:
		return "10"
	default:
		return "inf"
	}
}

func sortedKeys(m map[string]uint64) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
