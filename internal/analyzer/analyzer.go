package analyzer

import (
	"math"
	"sort"
	"strconv"
	"time"

	"vpn-detector/internal/config"
	"vpn-detector/internal/model"
	"vpn-detector/internal/target"
)

// Analyzer computes signals and verdicts.
type Analyzer struct {
	cfg     config.Config
	manager *target.Manager
}

// New creates analyzer.
func New(cfg config.Config, manager *target.Manager) *Analyzer {
	return &Analyzer{cfg: cfg, manager: manager}
}

// Evaluate produces verdict for finalized flow.
func (a *Analyzer) Evaluate(state *model.FlowState) model.Verdict {
	signals := a.buildSignals(state)
	score := 0.0
	for _, s := range signals {
		score += s.Points
	}
	verdict := verdictLabel(score, a.cfg)
	return model.Verdict{
		Flow:                state.Flow,
		Score:               score,
		Verdict:             verdict,
		Signals:             signals,
		FirstSeen:           state.FirstSeen,
		LastSeen:            state.LastSeen,
		PacketCount:         state.PacketCount,
		SuspiciousThreshold: a.cfg.Analysis.GlobalThresholdSuspicious,
		LikelyThreshold:     a.cfg.Analysis.GlobalThresholdLikely,
		DirectionSummaries:  summarizeDirections(state),
	}
}

func (a *Analyzer) buildSignals(state *model.FlowState) []model.Signal {
	var signals []model.Signal
	bw := func(name string) float64 {
		if w, ok := a.cfg.Weights[name]; ok {
			return w
		}
		return 0
	}

	if sig := a.signalTTLInitial(state, bw("ttl_initial_guess")); sig.Weight != 0 {
		signals = append(signals, sig)
	}
	if sig := a.signalTTLStability(state, bw("ttl_stability")); sig.Weight != 0 {
		signals = append(signals, sig)
	}
	if sig := a.signalMSSLow(state, bw("mss_low")); sig.Weight != 0 {
		signals = append(signals, sig)
	}
	if sig := a.signalMSSInstability(state, bw("mss_instability")); sig.Weight != 0 {
		signals = append(signals, sig)
	}
	if sig := a.signalMTUBlackhole(state, bw("mtu_blackhole_symptoms")); sig.Weight != 0 {
		signals = append(signals, sig)
	}
	if sig := a.signalFragmentRate(state, bw("ip_fragmentation_rate")); sig.Weight != 0 {
		signals = append(signals, sig)
	}
	if sig := a.signalRTTHigh(state, bw("synack_rtt_high")); sig.Weight != 0 {
		signals = append(signals, sig)
	}
	if sig := a.signalRTTJitter(state, bw("synack_rtt_jitter")); sig.Weight != 0 {
		signals = append(signals, sig)
	}
	if sig := a.signalTCPFingerprint(state, bw("tcp_options_fingerprint_rare")); sig.Weight != 0 {
		signals = append(signals, sig)
	}
	if sig := a.signalPathAsymmetry(state, bw("path_asymmetry_hint")); sig.Weight != 0 {
		signals = append(signals, sig)
	}
	if sig := a.signalUDPTunnel(state, bw("udp_tunnel_candidate")); sig.Weight != 0 {
		signals = append(signals, sig)
	}
	if sig := a.signalQUICExclusion(state, bw("known_quic_exclusion")); sig.Weight != 0 {
		signals = append(signals, sig)
	}
	if sig := a.signalOpenVPNSignature(state, bw("openvpn_udp_signature_hit")); sig.Weight != 0 {
		signals = append(signals, sig)
	}
	return signals
}

func (a *Analyzer) signalTTLInitial(state *model.FlowState, weight float64) model.Signal {
	ttl := firstTTL(state)
	if ttl == 0 || weight == 0 {
		return model.Signal{}
	}
	initial := guessInitialTTL(ttl)
	hops := initial - ttl
	points := 0.0
	if hops > a.cfg.Threshold.HopEstimate {
		points = weight
	}
	return model.Signal{
		Name:     "ttl_initial_guess",
		Value:    float64(hops),
		Weight:   weight,
		Points:   points,
		Evidence: "initial:" + itoa(initial),
	}
}

func (a *Analyzer) signalTTLStability(state *model.FlowState, weight float64) model.Signal {
	if weight == 0 {
		return model.Signal{}
	}
	ttls := aggregateTTL(state)
	if len(ttls) < 2 {
		return model.Signal{}
	}
	min, max := minMaxInt(ttls)
	delta := max - min
	points := 0.0
	if delta >= a.cfg.Threshold.TTLDelta {
		points = weight
	}
	return model.Signal{
		Name:     "ttl_stability",
		Value:    float64(delta),
		Weight:   weight,
		Points:   points,
		Evidence: "ttl_range",
	}
}

func (a *Analyzer) signalMSSLow(state *model.FlowState, weight float64) model.Signal {
	if weight == 0 {
		return model.Signal{}
	}
	mssVals := initiatorMSS(state)
	if len(mssVals) == 0 {
		mssVals = aggregateMSS(state)
	}
	if len(mssVals) == 0 {
		return model.Signal{}
	}
	min, _ := minMaxInt(mssVals)
	points := 0.0
	if min > 0 && min < a.cfg.Threshold.MSSLow {
		points = weight
	}
	return model.Signal{
		Name:     "mss_low",
		Value:    float64(min),
		Weight:   weight,
		Points:   points,
		Evidence: "min_mss",
	}
}

func (a *Analyzer) signalMSSInstability(state *model.FlowState, weight float64) model.Signal {
	if weight == 0 {
		return model.Signal{}
	}
	mssVals := aggregateMSS(state)
	if len(mssVals) < 2 {
		return model.Signal{}
	}
	min, max := minMaxInt(mssVals)
	delta := max - min
	points := 0.0
	if delta >= a.cfg.Threshold.MSSDelta {
		points = weight
	}
	return model.Signal{
		Name:     "mss_instability",
		Value:    float64(delta),
		Weight:   weight,
		Points:   points,
		Evidence: "mss_range",
	}
}

func (a *Analyzer) signalMTUBlackhole(state *model.FlowState, weight float64) model.Signal {
	if weight == 0 {
		return model.Signal{}
	}
	count := state.ICMPFragNeeded + state.Fragments
	points := 0.0
	if count >= a.cfg.Threshold.MTUBlackholeCount {
		points = weight
	}
	return model.Signal{
		Name:     "mtu_blackhole_symptoms",
		Value:    float64(count),
		Weight:   weight,
		Points:   points,
		Evidence: "frag_or_icmp",
	}
}

func (a *Analyzer) signalFragmentRate(state *model.FlowState, weight float64) model.Signal {
	if state.PacketCount == 0 || weight == 0 {
		return model.Signal{}
	}
	rate := float64(state.FragmentedPackets) / float64(state.PacketCount)
	points := 0.0
	if rate >= a.cfg.Threshold.FragmentRate {
		points = weight
	}
	return model.Signal{
		Name:     "ip_fragmentation_rate",
		Value:    rate,
		Weight:   weight,
		Points:   points,
		Evidence: "fragment_rate",
	}
}

func (a *Analyzer) signalRTTHigh(state *model.FlowState, weight float64) model.Signal {
	if len(state.RTTs) == 0 || weight == 0 {
		return model.Signal{}
	}
	rtt := state.RTTs[0]
	points := 0.0
	if rtt.Milliseconds() > int64(a.cfg.Threshold.RTTMs) {
		points = weight
	}
	return model.Signal{
		Name:     "synack_rtt_high",
		Value:    float64(rtt.Milliseconds()),
		Weight:   weight,
		Points:   points,
		Evidence: "syn_synack_rtt",
	}
}

func (a *Analyzer) signalRTTJitter(state *model.FlowState, weight float64) model.Signal {
	if len(state.RTTs) < 2 || weight == 0 {
		return model.Signal{}
	}
	min, max := minMaxDuration(state.RTTs)
	jitter := max - min
	points := 0.0
	if jitter.Milliseconds() > int64(a.cfg.Threshold.RTTJitterMs) {
		points = weight
	}
	return model.Signal{
		Name:     "synack_rtt_jitter",
		Value:    float64(jitter.Milliseconds()),
		Weight:   weight,
		Points:   points,
		Evidence: "rtt_jitter",
	}
}

func (a *Analyzer) signalTCPFingerprint(state *model.FlowState, weight float64) model.Signal {
	if weight == 0 {
		return model.Signal{}
	}
	fp := initiatorFingerprint(state)
	if fp == "" && len(state.Dir[0].TCPFingerprints) > 0 {
		fp = state.Dir[0].TCPFingerprints[0]
	} else if fp == "" && len(state.Dir[1].TCPFingerprints) > 0 {
		fp = state.Dir[1].TCPFingerprints[0]
	}
	if fp == "" {
		return model.Signal{}
	}
	points := 0.0
	if contains(a.cfg.Fingerprints.Allowlist, fp) {
		points = 0
	} else if contains(a.cfg.Fingerprints.Rare, fp) {
		points = weight
	}
	return model.Signal{
		Name:     "tcp_options_fingerprint_rare",
		Value:    1,
		Weight:   weight,
		Points:   points,
		Evidence: fp,
	}
}

func (a *Analyzer) signalPathAsymmetry(state *model.FlowState, weight float64) model.Signal {
	if len(state.RTTs) == 0 || weight == 0 {
		return model.Signal{}
	}
	// Use baseline of endpoint A if available.
	base := a.manager.Baseline(state.Flow.A.IP)
	if base == nil || base.RTTMax == 0 {
		return model.Signal{}
	}
	last := state.RTTs[len(state.RTTs)-1]
	diff := durationAbs(last - base.RTTMin)
	points := 0.0
	if diff.Milliseconds() > int64(a.cfg.Threshold.AsymmetryMs) {
		points = weight
	}
	return model.Signal{
		Name:     "path_asymmetry_hint",
		Value:    float64(diff.Milliseconds()),
		Weight:   weight,
		Points:   points,
		Evidence: "rtt_delta",
	}
}

func (a *Analyzer) signalUDPTunnel(state *model.FlowState, weight float64) model.Signal {
	if state.Flow.Proto != "UDP" || weight == 0 {
		return model.Signal{}
	}
	up := state.Dir[0]
	down := state.Dir[1]
	totalPackets := up.Packets + down.Packets
	if totalPackets == 0 {
		return model.Signal{}
	}
	bidirectional := up.Packets > 0 && down.Packets > 0
	duration := state.LastSeen.Sub(state.FirstSeen).Seconds()
	keepalive := up.SmallPackets + down.SmallPackets
	allTS := mergeAndSortTimestamps(state.Dir[0].UDPTimestamps, state.Dir[1].UDPTimestamps)
	reg := udpRegularity(allTS)
	smallRatio := float64(up.SmallPackets+down.SmallPackets) / float64(totalPackets)
	score := 0.0
	evidence := ""
	if bidirectional &&
		int(duration) >= a.cfg.Threshold.UDPDurationSeconds &&
		smallRatio >= a.cfg.Threshold.UDPSmallPacketRatio &&
		reg >= a.cfg.Threshold.UDPRegularityScore &&
		keepalive >= a.cfg.Threshold.UDPKeepaliveMin {
		score = weight
		evidence = "bidirectional"
		if isLikelyTunnelPort(state) {
			score += 0.3 * weight
		}
	}
	return model.Signal{
		Name:     "udp_tunnel_candidate",
		Value:    reg,
		Weight:   weight,
		Points:   score,
		Evidence: evidence,
	}
}

func (a *Analyzer) signalQUICExclusion(state *model.FlowState, weight float64) model.Signal {
	if weight == 0 || state.Flow.Proto != "UDP" {
		return model.Signal{}
	}
	if state.Flow.A.Port != 443 && state.Flow.B.Port != 443 {
		return model.Signal{}
	}
	prefix := state.Dir[0].PayloadPrefix
	if len(prefix) == 0 {
		prefix = state.Dir[1].PayloadPrefix
	}
	if len(prefix) == 0 {
		return model.Signal{}
	}
	if isLikelyQUIC(prefix) {
		return model.Signal{
			Name:     "known_quic_exclusion",
			Value:    1,
			Weight:   weight,
			Points:   weight,
			Evidence: "quic-long-header",
		}
	}
	return model.Signal{}
}

func (a *Analyzer) signalOpenVPNSignature(state *model.FlowState, weight float64) model.Signal {
	if weight == 0 || state.Flow.Proto != "UDP" {
		return model.Signal{}
	}
	if !a.cfg.MinimalDPIOpenVPN && !a.cfg.MinimalDPI {
		// allow QUIC exclusion minimal bytes even if dpi disabled, but OpenVPN signature only when enabled
		return model.Signal{}
	}
	prefixes := [][]byte{state.Dir[0].PayloadPrefix, state.Dir[1].PayloadPrefix}
	for _, p := range prefixes {
		if isLikelyOpenVPN(p) {
			return model.Signal{
				Name:     "openvpn_udp_signature_hit",
				Value:    1,
				Weight:   weight,
				Points:   weight,
				Evidence: "openvpn-like",
			}
		}
	}
	return model.Signal{}
}

// Helpers

func verdictLabel(score float64, cfg config.Config) string {
	if score >= cfg.Analysis.GlobalThresholdLikely {
		return "VPN_LIKELY"
	}
	if score >= cfg.Analysis.GlobalThresholdSuspicious {
		return "SUSPICIOUS_TUNNEL"
	}
	return "NONVPN"
}

func firstTTL(state *model.FlowState) int {
	for _, dir := range state.Dir {
		if len(dir.TTLValues) > 0 {
			return dir.TTLValues[0]
		}
	}
	return 0
}

func aggregateTTL(state *model.FlowState) []int {
	var out []int
	for _, dir := range state.Dir {
		out = append(out, dir.TTLValues...)
	}
	return out
}

func aggregateMSS(state *model.FlowState) []int {
	var out []int
	for _, dir := range state.Dir {
		out = append(out, dir.MSSValues...)
	}
	return out
}

func initiatorMSS(state *model.FlowState) []int {
	if !state.ClientSynSeen {
		return nil
	}
	return state.Dir[state.ClientDir].MSSValues
}

func initiatorFingerprint(state *model.FlowState) string {
	if !state.ClientSynSeen {
		return ""
	}
	if len(state.Dir[state.ClientDir].TCPFingerprints) == 0 {
		return ""
	}
	return state.Dir[state.ClientDir].TCPFingerprints[0]
}

func summarizeDirections(state *model.FlowState) map[string]model.DirectionSummary {
	sum := map[string]model.DirectionSummary{}
	for idx, dir := range state.Dir {
		name := "AtoB"
		if idx == 1 {
			name = "BtoA"
		}
		sum[name] = model.DirectionSummary{
			Packets: dir.Packets,
			Bytes:   dir.Bytes,
			Small:   dir.SmallPackets,
		}
	}
	return sum
}

func isLikelyTunnelPort(state *model.FlowState) bool {
	ports := []uint16{state.Flow.A.Port, state.Flow.B.Port}
	for _, p := range ports {
		if p == 1194 || p == 443 || p == 53 {
			return true
		}
	}
	return false
}

func udpRegularity(ts []time.Time) float64 {
	if len(ts) < 3 {
		return 0
	}
	var gaps []float64
	for i := 1; i < len(ts); i++ {
		gaps = append(gaps, ts[i].Sub(ts[i-1]).Seconds())
	}
	med := median(gaps)
	if med == 0 {
		return 0
	}
	var mad []float64
	for _, g := range gaps {
		diff := g - med
		if diff < 0 {
			diff = -diff
		}
		mad = append(mad, diff)
	}
	madMedian := median(mad)
	if madMedian == 0 {
		return 1
	}
	score := 1 - (madMedian / med)
	if score < 0 {
		return 0
	}
	if score > 1 {
		return 1
	}
	return score
}

func mergeAndSortTimestamps(a, b []time.Time) []time.Time {
	out := append([]time.Time{}, a...)
	out = append(out, b...)
	sort.Slice(out, func(i, j int) bool { return out[i].Before(out[j]) })
	return out
}

func isLikelyQUIC(prefix []byte) bool {
	if len(prefix) < 5 {
		return false
	}
	first := prefix[0]
	if (first & 0x80) == 0 {
		return false
	}
	version := uint32(prefix[1])<<24 | uint32(prefix[2])<<16 | uint32(prefix[3])<<8 | uint32(prefix[4])
	return version != 0
}

func isLikelyOpenVPN(prefix []byte) bool {
	if len(prefix) < 1 {
		return false
	}
	b := prefix[0]
	if (b&0xF0) == 0x20 || (b&0xF0) == 0x30 {
		return true
	}
	if len(prefix) >= 2 && (b == 0x38 || b == 0x28) && prefix[1] == 0x00 {
		return true
	}
	return false
}

func median(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	cp := append([]float64{}, values...)
	sort.Float64s(cp)
	mid := len(cp) / 2
	if len(cp)%2 == 0 {
		return (cp[mid-1] + cp[mid]) / 2
	}
	return cp[mid]
}

func minMaxInt(vals []int) (int, int) {
	min := math.MaxInt
	max := math.MinInt
	for _, v := range vals {
		if v < min {
			min = v
		}
		if v > max {
			max = v
		}
	}
	if min == math.MaxInt {
		min = 0
	}
	if max == math.MinInt {
		max = 0
	}
	return min, max
}

func minMaxDuration(vals []time.Duration) (time.Duration, time.Duration) {
	min := time.Duration(math.MaxInt64)
	max := time.Duration(math.MinInt64)
	for _, v := range vals {
		if v < min {
			min = v
		}
		if v > max {
			max = v
		}
	}
	if min == time.Duration(math.MaxInt64) {
		min = 0
	}
	if max == time.Duration(math.MinInt64) {
		max = 0
	}
	return min, max
}

func guessInitialTTL(ttl int) int {
	candidates := []int{32, 60, 64, 128, 255}
	best := candidates[0]
	for _, c := range candidates {
		if ttl <= c {
			best = c
			break
		}
	}
	return best
}

func durationAbs(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func itoa(v int) string {
	return strconv.Itoa(v)
}
