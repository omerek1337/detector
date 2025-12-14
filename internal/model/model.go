package model

import (
	"net/netip"
	"time"
)

// Endpoint represents IP:port.
type Endpoint struct {
	IP   string `json:"ip"`
	Port uint16 `json:"port"`
}

// FlowKeyNormalized is canonical (A<=B lexicographically) with proto.
type FlowKeyNormalized struct {
	A     Endpoint `json:"a"`
	B     Endpoint `json:"b"`
	Proto string   `json:"proto"`
}

// FlowTuple is an observed 5-tuple in packet order.
type FlowTuple struct {
	SrcIP   string
	DstIP   string
	SrcPort uint16
	DstPort uint16
	Proto   string
}

// Direction describes packet direction relative to normalized key.
type Direction int

const (
	DirAtoB Direction = iota
	DirBtoA
)

// NormalizeFlow builds canonical key and direction.
func NormalizeFlow(t FlowTuple) (FlowKeyNormalized, Direction) {
	endA := Endpoint{IP: t.SrcIP, Port: t.SrcPort}
	endB := Endpoint{IP: t.DstIP, Port: t.DstPort}
	if greaterEndpoint(endA, endB) {
		endA, endB = endB, endA
		return FlowKeyNormalized{A: endA, B: endB, Proto: t.Proto}, DirBtoA
	}
	return FlowKeyNormalized{A: endA, B: endB, Proto: t.Proto}, DirAtoB
}

func greaterEndpoint(a, b Endpoint) bool {
	ipa, errA := netip.ParseAddr(a.IP)
	ipb, errB := netip.ParseAddr(b.IP)
	if errA == nil && errB == nil {
		if ipa.Compare(ipb) != 0 {
			return ipa.Compare(ipb) > 0
		}
	} else if a.IP != b.IP {
		return a.IP > b.IP
	}
	return a.Port > b.Port
}

// Observation is a decoded packet view.
type Observation struct {
	FlowTuple FlowTuple         `json:"flow_tuple"`
	Flow      FlowKeyNormalized `json:"flow"`
	Direction Direction         `json:"direction"`
	Timestamp time.Time         `json:"ts"`
	TTL       int               `json:"ttl"`
	Length    int               `json:"length"`

	// TCP
	TCPSyn       bool
	TCPSynAck    bool
	TCPAck       bool
	MSS          int
	WindowScale  int
	HasSACK      bool
	HasTimestamp bool
	HasECN       bool
	TSVal        uint32
	TSEcho       uint32

	// IP fragmentation
	FragmentOffset int
	MoreFragments  bool

	// ICMP
	ICMPType uint8
	ICMPCode uint8

	// UDP / payload prefix
	IsUDP         bool
	PayloadPrefix []byte
}

// Signal is the output of a heuristic.
type Signal struct {
	Name     string  `json:"name"`
	Value    float64 `json:"value"`
	Weight   float64 `json:"weight"`
	Points   float64 `json:"points"`
	Evidence string  `json:"evidence"`
}

// Verdict represents final decision for a flow.
type Verdict struct {
	Flow                FlowKeyNormalized           `json:"flow"`
	Score               float64                     `json:"score"`
	Verdict             string                      `json:"verdict"`
	Signals             []Signal                    `json:"signals"`
	FirstSeen           time.Time                   `json:"first_seen"`
	LastSeen            time.Time                   `json:"last_seen"`
	PacketCount         int                         `json:"packet_count"`
	SuspiciousThreshold float64                     `json:"suspicious_threshold,omitempty"`
	LikelyThreshold     float64                     `json:"likely_threshold,omitempty"`
	DirectionSummaries  map[string]DirectionSummary `json:"direction_stats,omitempty"`
}

// FlowState maintains counters per canonical flow with directional stats.
type FlowState struct {
	Flow        FlowKeyNormalized
	FirstSeen   time.Time
	LastSeen    time.Time
	PacketCount int

	Dir [2]DirectionStats

	Fragments         int
	FragmentedPackets int
	ICMPFragNeeded    int

	ClientSynSeen bool
	ClientDir     Direction
	SYNTs         time.Time
	SYNACKTs      time.Time
	RTTs          []time.Duration
}

// DirectionStats holds per-direction counters.
type DirectionStats struct {
	Packets         int
	Bytes           int
	SmallPackets    int
	TTLValues       []int
	MSSValues       []int
	TCPFingerprints []string
	UDPTimestamps   []time.Time
	Sizes           []int
	PayloadPrefix   []byte
}

// DirectionSummary is a compact view for JSON output.
type DirectionSummary struct {
	Packets int `json:"packets"`
	Bytes   int `json:"bytes"`
	Small   int `json:"small_packets"`
}

// Baseline keeps per-source stability.
type Baseline struct {
	TTLMin  int
	TTLMax  int
	MSSMin  int
	MSSMax  int
	RTTMin  time.Duration
	RTTMax  time.Duration
	Updated time.Time
}
