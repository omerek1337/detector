package pcap

import (
	"context"
	"sort"
	"time"

	"vpn-detector/internal/config"
	"vpn-detector/internal/model"
	"vpn-detector/internal/sensor"
)

// Summary holds aggregate PCAP info.
type Summary struct {
	ProtoPackets        map[string]int
	TCPDstPorts         map[uint16]int
	UDPDstPorts         map[uint16]int
	UDPFlowsLong        int
	UDPTunnelCandidates int
	TopUDPFlows         []UDPFlowInfo
	TotalFlows          int
}

// UDPFlowInfo describes a UDP flow.
type UDPFlowInfo struct {
	Key         model.FlowKeyNormalized
	Duration    time.Duration
	PacketsUp   int
	PacketsDown int
	BytesUp     int
	BytesDown   int
	SmallRatio  float64
	Regularity  float64
}

// Summarize computes PCAP summary.
func Summarize(ctx context.Context, cfg config.Config, path string, top int) (Summary, error) {
	obsCh := make(chan model.Observation, 1024)
	errCh := make(chan error, 1)
	go func() {
		errCh <- sensor.StreamPCAP(ctx, path, obsCh)
	}()
	agg := newAgg(cfg)
	for {
		select {
		case <-ctx.Done():
			return Summary{}, ctx.Err()
		case err := <-errCh:
			if err != nil {
				return Summary{}, err
			}
			return agg.finish(top), nil
		case obs := <-obsCh:
			agg.add(obs)
		}
	}
}

type flowAgg struct {
	first time.Time
	last  time.Time
	dir   [2]dirAgg
	proto string
}

type dirAgg struct {
	packets       int
	bytes         int
	smallPackets  int
	timestamps    []time.Time
	payloadPrefix []byte
}

type aggregator struct {
	cfg       config.Config
	flows     map[model.FlowKeyNormalized]*flowAgg
	protoPkts map[string]int
	tcpDst    map[uint16]int
	udpDst    map[uint16]int
}

func newAgg(cfg config.Config) *aggregator {
	return &aggregator{
		cfg:       cfg,
		flows:     make(map[model.FlowKeyNormalized]*flowAgg),
		protoPkts: make(map[string]int),
		tcpDst:    make(map[uint16]int),
		udpDst:    make(map[uint16]int),
	}
}

func (a *aggregator) add(obs model.Observation) {
	a.protoPkts[obs.Flow.Proto]++
	switch obs.FlowTuple.Proto {
	case "TCP":
		a.tcpDst[obs.FlowTuple.DstPort]++
	case "UDP":
		a.udpDst[obs.FlowTuple.DstPort]++
	}
	st, ok := a.flows[obs.Flow]
	if !ok {
		st = &flowAgg{proto: obs.Flow.Proto, first: obs.Timestamp}
		a.flows[obs.Flow] = st
	}
	if st.first.IsZero() || obs.Timestamp.Before(st.first) {
		st.first = obs.Timestamp
	}
	if obs.Timestamp.After(st.last) {
		st.last = obs.Timestamp
	}
	dir := obs.Direction
	ds := &st.dir[dir]
	ds.packets++
	ds.bytes += obs.Length
	if obs.Length <= a.cfg.Threshold.UDPPacketSize && obs.Length > 0 {
		ds.smallPackets++
	}
	if obs.IsUDP {
		ds.timestamps = append(ds.timestamps, obs.Timestamp)
		if len(ds.payloadPrefix) == 0 && len(obs.PayloadPrefix) > 0 {
			ds.payloadPrefix = append([]byte{}, obs.PayloadPrefix...)
		}
	}
}

func (a *aggregator) finish(top int) Summary {
	if top <= 0 {
		top = 10
	}
	var udpInfo []UDPFlowInfo
	longCount := 0
	candidates := 0
	for k, v := range a.flows {
		if v.proto != "UDP" {
			continue
		}
		duration := v.last.Sub(v.first)
		up := v.dir[0]
		down := v.dir[1]
		totalPackets := up.packets + down.packets
		if int(duration.Seconds()) >= a.cfg.Threshold.UDPDurationSeconds {
			longCount++
		}
		smallRatio := 0.0
		if totalPackets > 0 {
			smallRatio = float64(up.smallPackets+down.smallPackets) / float64(totalPackets)
		}
		reg := udpRegularity(mergeAndSortTimestamps(up.timestamps, down.timestamps))
		if totalPackets > 0 {
			info := UDPFlowInfo{
				Key:         k,
				Duration:    duration,
				PacketsUp:   up.packets,
				PacketsDown: down.packets,
				BytesUp:     up.bytes,
				BytesDown:   down.bytes,
				SmallRatio:  smallRatio,
				Regularity:  reg,
			}
			if isUDPTunnelCandidate(info, a.cfg) {
				candidates++
			}
			udpInfo = append(udpInfo, info)
		}
	}
	sort.Slice(udpInfo, func(i, j int) bool {
		return udpInfo[i].Duration > udpInfo[j].Duration
	})
	if len(udpInfo) > top {
		udpInfo = udpInfo[:top]
	}
	return Summary{
		ProtoPackets:        a.protoPkts,
		TCPDstPorts:         topPorts(a.tcpDst, top),
		UDPDstPorts:         topPorts(a.udpDst, top),
		UDPFlowsLong:        longCount,
		UDPTunnelCandidates: candidates,
		TopUDPFlows:         udpInfo,
		TotalFlows:          len(a.flows),
	}
}

func topPorts(m map[uint16]int, top int) map[uint16]int {
	type kv struct {
		Port  uint16
		Count int
	}
	var list []kv
	for p, c := range m {
		list = append(list, kv{Port: p, Count: c})
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].Count > list[j].Count
	})
	if len(list) > top {
		list = list[:top]
	}
	res := make(map[uint16]int)
	for _, kv := range list {
		res[kv.Port] = kv.Count
	}
	return res
}

func isUDPTunnelCandidate(info UDPFlowInfo, cfg config.Config) bool {
	bidir := info.PacketsUp > 0 && info.PacketsDown > 0
	if !bidir {
		return false
	}
	if int(info.Duration.Seconds()) < cfg.Threshold.UDPDurationSeconds {
		return false
	}
	if info.SmallRatio < cfg.Threshold.UDPSmallPacketRatio {
		return false
	}
	if info.Regularity < cfg.Threshold.UDPRegularityScore {
		return false
	}
	return true
}

// reuse helpers
func mergeAndSortTimestamps(a, b []time.Time) []time.Time {
	out := append([]time.Time{}, a...)
	out = append(out, b...)
	sort.Slice(out, func(i, j int) bool { return out[i].Before(out[j]) })
	return out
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
