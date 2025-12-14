package config

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config drives detector behavior.
type Config struct {
	Capture           CaptureConfig      `json:"capture"`
	Analysis          AnalysisConfig     `json:"analysis"`
	Weights           map[string]float64 `json:"weights"`
	Threshold         ThresholdConfig    `json:"threshold"`
	Fingerprints      FingerprintRules   `json:"fingerprints"`
	Output            OutputConfig       `json:"output"`
	Probing           ProbingConfig      `json:"probing"`
	MinimalDPI        bool               `json:"minimal_dpi"`
	MinimalDPIOpenVPN bool               `json:"minimal_dpi_openvpn"`
}

// Duration wraps time.Duration for flexible JSON/YAML parsing.
type Duration time.Duration

// Duration returns the inner time.Duration.
func (d Duration) Duration() time.Duration {
	return time.Duration(d)
}

// UnmarshalJSON accepts strings (e.g. "30s") or numbers (seconds).
func (d *Duration) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "null" || s == "" {
		*d = 0
		return nil
	}
	if strings.HasPrefix(s, "\"") && strings.HasSuffix(s, "\"") {
		txt := strings.Trim(s, "\"")
		parsed, err := time.ParseDuration(txt)
		if err != nil {
			return err
		}
		*d = Duration(parsed)
		return nil
	}
	if strings.ContainsAny(s, "abcdefhijkmnopqrstuvwxyz") {
		// handle bare duration string without quotes (from YAML superset)
		parsed, err := time.ParseDuration(s)
		if err != nil {
			return err
		}
		*d = Duration(parsed)
		return nil
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return err
	}
	*d = Duration(time.Duration(f * float64(time.Second)))
	return nil
}

// CaptureConfig controls packet capture.
type CaptureConfig struct {
	Interface      string `json:"interface"`
	Snaplen        int    `json:"snaplen"`
	BPF            string `json:"bpf"`
	PrometheusAddr string `json:"prometheus_addr"`
}

// AnalysisConfig limits flow processing.
type AnalysisConfig struct {
	MaxPacketsPerFlow         int      `json:"max_packets_per_flow"`
	MaxDurationPerFlow        Duration `json:"max_duration_per_flow"`
	FlowExpiry                Duration `json:"flow_expiry"`
	GlobalThresholdSuspicious float64  `json:"global_threshold_suspicious"`
	GlobalThresholdLikely     float64  `json:"global_threshold_likely"`
	Profile                   string   `json:"profile"`
}

// ThresholdConfig contains per-signal thresholds.
type ThresholdConfig struct {
	HopEstimate         int     `json:"hop_estimate"`
	TTLDelta            int     `json:"ttl_delta"`
	MSSLow              int     `json:"mss_low"`
	MSSDelta            int     `json:"mss_delta"`
	RTTMs               int     `json:"rtt_ms"`
	RTTJitterMs         int     `json:"rtt_jitter_ms"`
	FragmentRate        float64 `json:"fragment_rate"`
	MTUBlackholeCount   int     `json:"mtu_blackhole_count"`
	UDPDurationSeconds  int     `json:"udp_duration_seconds"`
	UDPPacketSize       int     `json:"udp_small_packet_size"`
	UDPRegularityScore  float64 `json:"udp_regularity_score"`
	AsymmetryMs         int     `json:"asymmetry_ms"`
	UDPSmallPacketRatio float64 `json:"udp_small_packet_ratio"`
	UDPKeepaliveMin     int     `json:"udp_keepalive_min"`
}

// FingerprintRules configures TCP option rarity lists.
type FingerprintRules struct {
	Rare      []string `json:"rare"`
	Allowlist []string `json:"allowlist"`
}

// OutputConfig controls logging.
type OutputConfig struct {
	LogPath  string  `json:"log_path"`
	MinScore float64 `json:"min_score"`
	TopK     int     `json:"top_k"`
}

// ProbingConfig configures optional active probing.
type ProbingConfig struct {
	Enabled      bool     `json:"enabled"`
	RatePerMin   int      `json:"rate_per_min"`
	Timeout      Duration `json:"timeout"`
	MaxPerTarget int      `json:"max_per_target"`
}

// Default returns conservative defaults.
func Default() Config {
	return Config{
		Capture: CaptureConfig{
			Snaplen:        65535,
			BPF:            "ip",
			PrometheusAddr: ":9102",
		},
		Analysis: AnalysisConfig{
			MaxPacketsPerFlow:         40,
			MaxDurationPerFlow:        Duration(30 * time.Second),
			FlowExpiry:                Duration(60 * time.Second),
			GlobalThresholdSuspicious: 3.0,
			GlobalThresholdLikely:     5.5,
		},
		Weights: map[string]float64{
			"ttl_initial_guess":            1.0,
			"ttl_stability":                0.6,
			"mss_low":                      0.8,
			"mss_instability":              0.6,
			"mtu_blackhole_symptoms":       0.7,
			"ip_fragmentation_rate":        0.7,
			"synack_rtt_high":              0.9,
			"synack_rtt_jitter":            0.7,
			"tcp_options_fingerprint_rare": 1.2,
			"path_asymmetry_hint":          0.6,
			"udp_tunnel_candidate":         1.0,
			"openvpn_udp_signature_hit":    2.5,
			"known_quic_exclusion":         -1.0,
		},
		Threshold: ThresholdConfig{
			HopEstimate:         15,
			TTLDelta:            10,
			MSSLow:              1200,
			MSSDelta:            200,
			RTTMs:               120,
			RTTJitterMs:         50,
			FragmentRate:        0.2,
			MTUBlackholeCount:   1,
			UDPDurationSeconds:  20,
			UDPPacketSize:       160,
			UDPRegularityScore:  0.7,
			AsymmetryMs:         80,
			UDPSmallPacketRatio: 0.6,
			UDPKeepaliveMin:     3,
		},
		Fingerprints: FingerprintRules{
			Rare:      []string{"mss1460,sack,ts,ws64", "mss1200,sack,ts,ws32,ecn"},
			Allowlist: []string{"mss1460,sack,ts,ws128"},
		},
		Output: OutputConfig{
			LogPath:  "",
			MinScore: 0,
			TopK:     0,
		},
		Probing: ProbingConfig{
			Enabled:      false,
			RatePerMin:   10,
			Timeout:      Duration(800 * time.Millisecond),
			MaxPerTarget: 2,
		},
		MinimalDPI:        false,
		MinimalDPIOpenVPN: false,
	}
}

// Load reads YAML or JSON config.
func Load(path string) (Config, error) {
	cfg := Default()
	f, err := os.Open(path)
	if err != nil {
		return cfg, fmt.Errorf("open config: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		return cfg, fmt.Errorf("read config: %w", err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return cfg, fmt.Errorf("empty config")
	}
	// Try JSON first.
	if err := json.Unmarshal(data, &cfg); err == nil {
		applyProfileDefaults(&cfg)
		if !cfg.MinimalDPIOpenVPN {
			cfg.MinimalDPIOpenVPN = cfg.MinimalDPI
		}
		return cfg, nil
	}
	raw, err := parseYAMLSuperset(data)
	if err != nil {
		return cfg, fmt.Errorf("parse yaml: %w", err)
	}
	jsonBytes, err := json.Marshal(raw)
	if err != nil {
		return cfg, fmt.Errorf("marshal intermediate: %w", err)
	}
	if err := json.Unmarshal(jsonBytes, &cfg); err != nil {
		return cfg, fmt.Errorf("convert config: %w", err)
	}
	applyProfileDefaults(&cfg)
	if !cfg.MinimalDPIOpenVPN {
		cfg.MinimalDPIOpenVPN = cfg.MinimalDPI
	}
	return cfg, nil
}

func applyProfileDefaults(cfg *Config) {
	if strings.EqualFold(cfg.Analysis.Profile, "dataset") {
		// apply only if still at defaults
		if cfg.Analysis.GlobalThresholdSuspicious == Default().Analysis.GlobalThresholdSuspicious {
			cfg.Analysis.GlobalThresholdSuspicious = 2.0
		}
		if cfg.Analysis.GlobalThresholdLikely == Default().Analysis.GlobalThresholdLikely {
			cfg.Analysis.GlobalThresholdLikely = 3.5
		}
	}
	if strings.EqualFold(cfg.Analysis.Profile, "lab") {
		if cfg.Analysis.GlobalThresholdSuspicious == Default().Analysis.GlobalThresholdSuspicious {
			cfg.Analysis.GlobalThresholdSuspicious = 2.5
		}
		if cfg.Analysis.GlobalThresholdLikely == Default().Analysis.GlobalThresholdLikely {
			cfg.Analysis.GlobalThresholdLikely = 4.0
		}
	}
}

// Minimal YAML superset parser (maps/lists/scalars).
func parseYAMLSuperset(data []byte) (interface{}, error) {
	lines := strings.Split(string(data), "\n")
	var tokens []yamlToken
	for idx, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		tokens = append(tokens, yamlToken{
			indent:  indent,
			content: trimmed,
			line:    idx + 1,
		})
	}
	parser := &yamlParser{tokens: tokens}
	val, _, err := parser.parseBlock(0, 0)
	return val, err
}

type yamlToken struct {
	indent  int
	content string
	line    int
}

type yamlParser struct {
	tokens []yamlToken
}

func (p *yamlParser) parseBlock(idx int, indent int) (interface{}, int, error) {
	if idx >= len(p.tokens) {
		return map[string]interface{}{}, idx, nil
	}
	if p.tokens[idx].indent < indent {
		return map[string]interface{}{}, idx, nil
	}
	isList := strings.HasPrefix(p.tokens[idx].content, "-")
	if isList {
		var arr []interface{}
		for idx < len(p.tokens) {
			tok := p.tokens[idx]
			if tok.indent < indent || !strings.HasPrefix(tok.content, "-") {
				break
			}
			itemContent := strings.TrimSpace(strings.TrimPrefix(tok.content, "-"))
			idx++
			if itemContent == "" {
				val, next, err := p.parseBlock(idx, tok.indent+2)
				if err != nil {
					return nil, idx, err
				}
				idx = next
				arr = append(arr, val)
				continue
			}
			if key, valStr, ok := splitKeyVal(itemContent); ok {
				m := map[string]interface{}{}
				if valStr != "" {
					m[key] = parseScalar(valStr)
				} else {
					parsed, next, err := p.parseBlock(idx, tok.indent+2)
					if err != nil {
						return nil, idx, err
					}
					m[key] = parsed
					idx = next
				}
				for idx < len(p.tokens) && p.tokens[idx].indent >= tok.indent+2 {
					nt := p.tokens[idx]
					if nt.indent > tok.indent+2 {
						return nil, idx, fmt.Errorf("invalid indent at line %d", nt.line)
					}
					key2, val2, ok2 := splitKeyVal(nt.content)
					if !ok2 {
						return nil, idx, fmt.Errorf("expected key: value at line %d", nt.line)
					}
					idx++
					if val2 != "" {
						m[key2] = parseScalar(val2)
					} else {
						parsed, next, err := p.parseBlock(idx, nt.indent+2)
						if err != nil {
							return nil, idx, err
						}
						m[key2] = parsed
						idx = next
					}
				}
				arr = append(arr, m)
				continue
			}
			arr = append(arr, parseScalar(itemContent))
		}
		return arr, idx, nil
	}

	result := map[string]interface{}{}
	for idx < len(p.tokens) {
		tok := p.tokens[idx]
		if tok.indent < indent {
			break
		}
		if tok.indent > indent {
			return nil, idx, fmt.Errorf("unexpected indent at line %d", tok.line)
		}
		key, valStr, ok := splitKeyVal(tok.content)
		if !ok {
			return nil, idx, fmt.Errorf("expected key: value at line %d", tok.line)
		}
		idx++
		if valStr != "" {
			result[key] = parseScalar(valStr)
			continue
		}
		parsed, next, err := p.parseBlock(idx, tok.indent+2)
		if err != nil {
			return nil, idx, err
		}
		result[key] = parsed
		idx = next
	}
	return result, idx, nil
}

func splitKeyVal(s string) (string, string, bool) {
	parts := strings.SplitN(s, ":", 2)
	if len(parts) != 2 {
		return "", "", false
	}
	return strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), true
}

func parseScalar(s string) interface{} {
	if s == "" {
		return ""
	}
	switch strings.ToLower(s) {
	case "true":
		return true
	case "false":
		return false
	case "null":
		return nil
	}
	if strings.HasPrefix(s, "\"") && strings.HasSuffix(s, "\"") {
		return strings.Trim(s, "\"")
	}
	if strings.HasPrefix(s, "'") && strings.HasSuffix(s, "'") {
		return strings.Trim(s, "'")
	}
	if i, err := strconv.ParseInt(s, 10, 64); err == nil {
		return i
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return f
	}
	return s
}
