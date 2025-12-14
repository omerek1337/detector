package target

import (
	"strconv"
	"strings"
	"sync"
	"time"

	"vpn-detector/internal/config"
	"vpn-detector/internal/model"
)

// Manager tracks flows and baselines.
type Manager struct {
	cfg       config.AnalysisConfig
	threshold config.ThresholdConfig
	mu        sync.Mutex
	flows     map[model.FlowKeyNormalized]*model.FlowState
	baselines map[string]*model.Baseline
}

// New creates a manager.
func New(cfg config.AnalysisConfig, threshold config.ThresholdConfig) *Manager {
	return &Manager{
		cfg:       cfg,
		threshold: threshold,
		flows:     make(map[model.FlowKeyNormalized]*model.FlowState),
		baselines: make(map[string]*model.Baseline),
	}
}

// UpsertFlow updates flow state with observation and returns finalized flag.
func (m *Manager) UpsertFlow(obs model.Observation) (*model.FlowState, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	state, ok := m.flows[obs.Flow]
	if !ok {
		state = &model.FlowState{
			Flow: obs.Flow,
		}
		m.flows[obs.Flow] = state
	}
	m.updateState(state, obs)
	final := m.shouldFinalize(state, obs.Timestamp)
	if final {
		delete(m.flows, obs.Flow)
	}
	return state, final
}

func (m *Manager) updateState(state *model.FlowState, obs model.Observation) {
	if state.PacketCount == 0 {
		state.FirstSeen = obs.Timestamp
	}
	state.LastSeen = obs.Timestamp
	state.PacketCount++

	dir := obs.Direction
	ds := &state.Dir[dir]
	ds.Packets++
	ds.Bytes += obs.Length
	ds.Sizes = append(ds.Sizes, obs.Length)
	limit := m.threshold.UDPPacketSize
	if limit == 0 {
		limit = 200
	}
	if obs.Length > 0 && obs.Length <= limit {
		ds.SmallPackets++
	}
	if obs.TTL > 0 {
		ds.TTLValues = append(ds.TTLValues, obs.TTL)
	}
	if obs.MSS > 0 {
		ds.MSSValues = append(ds.MSSValues, obs.MSS)
	}
	if obs.TCPSyn {
		state.ClientSynSeen = true
		state.ClientDir = dir
		state.SYNTs = obs.Timestamp
		if fp := fingerprintFromObservation(obs); fp != "" {
			ds.TCPFingerprints = append(ds.TCPFingerprints, fp)
		}
	}
	if obs.TCPSynAck {
		state.SYNACKTs = obs.Timestamp
		if state.ClientSynSeen && !obs.Timestamp.IsZero() && !state.SYNTs.IsZero() {
			rtt := obs.Timestamp.Sub(state.SYNTs)
			if rtt > 0 {
				state.RTTs = append(state.RTTs, rtt)
			}
		}
	}
	if obs.FragmentOffset > 0 || obs.MoreFragments {
		state.Fragments++
	}
	if obs.FragmentOffset > 0 {
		state.FragmentedPackets++
	}
	if obs.ICMPType == 3 && obs.ICMPCode == 4 {
		state.ICMPFragNeeded++
	}
	if obs.IsUDP {
		ds.UDPTimestamps = append(ds.UDPTimestamps, obs.Timestamp)
		if len(ds.PayloadPrefix) == 0 && len(obs.PayloadPrefix) > 0 {
			ds.PayloadPrefix = append([]byte{}, obs.PayloadPrefix...)
		}
	}
	m.updateBaseline(obs, state)
}

func fingerprintFromObservation(obs model.Observation) string {
	if !obs.TCPSyn {
		return ""
	}
	parts := []string{}
	if obs.MSS > 0 {
		parts = append(parts, "mss"+itoa(obs.MSS))
	}
	if obs.HasSACK {
		parts = append(parts, "sack")
	}
	if obs.HasTimestamp {
		parts = append(parts, "ts")
	}
	if obs.WindowScale > 0 {
		parts = append(parts, "ws"+itoa(obs.WindowScale))
	}
	if obs.HasECN {
		parts = append(parts, "ecn")
	}
	return stringsJoin(parts, ",")
}

func stringsJoin(list []string, sep string) string {
	switch len(list) {
	case 0:
		return ""
	case 1:
		return list[0]
	}
	n := len(sep) * (len(list) - 1)
	for _, s := range list {
		n += len(s)
	}
	var b strings.Builder
	b.Grow(n)
	for i, s := range list {
		if i > 0 {
			b.WriteString(sep)
		}
		b.WriteString(s)
	}
	return b.String()
}

func itoa(v int) string {
	return strconv.Itoa(v)
}

func (m *Manager) shouldFinalize(state *model.FlowState, now time.Time) bool {
	if m.cfg.MaxPacketsPerFlow > 0 && state.PacketCount >= m.cfg.MaxPacketsPerFlow {
		return true
	}
	if m.cfg.MaxDurationPerFlow.Duration() > 0 && now.Sub(state.FirstSeen) >= m.cfg.MaxDurationPerFlow.Duration() {
		return true
	}
	return false
}

// Expire removes old flows.
func (m *Manager) Expire(now time.Time) []*model.FlowState {
	m.mu.Lock()
	defer m.mu.Unlock()
	var expired []*model.FlowState
	for k, st := range m.flows {
		if now.Sub(st.LastSeen) >= m.cfg.FlowExpiry.Duration() {
			expired = append(expired, st)
			delete(m.flows, k)
		}
	}
	return expired
}

// Flush returns all tracked flows and clears the table.
func (m *Manager) Flush() []*model.FlowState {
	m.mu.Lock()
	defer m.mu.Unlock()
	var list []*model.FlowState
	for k, st := range m.flows {
		list = append(list, st)
		delete(m.flows, k)
	}
	return list
}

// Baseline returns per-source baseline.
func (m *Manager) Baseline(ip string) *model.Baseline {
	m.mu.Lock()
	defer m.mu.Unlock()
	if b, ok := m.baselines[ip]; ok {
		return b
	}
	return nil
}

func (m *Manager) updateBaseline(obs model.Observation, state *model.FlowState) {
	src := obs.FlowTuple.SrcIP
	b, ok := m.baselines[src]
	if !ok {
		b = &model.Baseline{
			TTLMin:  obs.TTL,
			TTLMax:  obs.TTL,
			MSSMin:  obs.MSS,
			MSSMax:  obs.MSS,
			Updated: obs.Timestamp,
		}
		m.baselines[src] = b
	}
	if obs.TTL > 0 {
		if obs.TTL < b.TTLMin || b.TTLMin == 0 {
			b.TTLMin = obs.TTL
		}
		if obs.TTL > b.TTLMax {
			b.TTLMax = obs.TTL
		}
	}
	if obs.MSS > 0 {
		if obs.MSS < b.MSSMin || b.MSSMin == 0 {
			b.MSSMin = obs.MSS
		}
		if obs.MSS > b.MSSMax {
			b.MSSMax = obs.MSS
		}
	}
	if len(state.RTTs) > 0 {
		rtt := state.RTTs[len(state.RTTs)-1]
		if b.RTTMin == 0 || rtt < b.RTTMin {
			b.RTTMin = rtt
		}
		if rtt > b.RTTMax {
			b.RTTMax = rtt
		}
	}
	b.Updated = obs.Timestamp
}
