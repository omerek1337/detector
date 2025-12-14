package probing

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"sync"
	"time"

	"vpn-detector/internal/config"
	"vpn-detector/internal/model"
)

var pingRTT = regexp.MustCompile(`time=([0-9.]+)\s*ms`)

// Prober issues limited active probes (lab-only).
type Prober struct {
	cfg       config.ProbingConfig
	mu        sync.Mutex
	lastProbe map[string]time.Time
	counts    map[string]int
}

// New creates prober.
func New(cfg config.ProbingConfig) *Prober {
	return &Prober{
		cfg:       cfg,
		lastProbe: make(map[string]time.Time),
		counts:    make(map[string]int),
	}
}

// MaybeProbe runs a single ping to one endpoint to gather RTT.
func (p *Prober) MaybeProbe(ctx context.Context, flow model.FlowKeyNormalized) *model.Signal {
	if !p.cfg.Enabled {
		return nil
	}
	target := flow.B.IP
	p.mu.Lock()
	last := p.lastProbe[target]
	if time.Since(last) < time.Minute/time.Duration(max(1, p.cfg.RatePerMin)) {
		p.mu.Unlock()
		return nil
	}
	if p.cfg.MaxPerTarget > 0 && p.counts[target] >= p.cfg.MaxPerTarget {
		p.mu.Unlock()
		return nil
	}
	p.lastProbe[target] = time.Now()
	p.counts[target]++
	p.mu.Unlock()

	timeout := p.cfg.Timeout.Duration()
	if timeout == 0 {
		timeout = 800 * time.Millisecond
	}
	// ping -c1 -W timeout(ms)
	ctx, cancel := context.WithTimeout(ctx, timeout+200*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ping", "-c", "1", "-W", fmt.Sprintf("%d", int(timeout/time.Millisecond)), target)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return nil
	}
	match := pingRTT.FindStringSubmatch(out.String())
	if len(match) != 2 {
		return nil
	}
	rttMs := parseFloat(match[1])
	return &model.Signal{
		Name:     "active_probe_rtt",
		Value:    rttMs,
		Weight:   0.5,
		Points:   0.5, // mild influence
		Evidence: "ping",
	}
}

func parseFloat(s string) float64 {
	v, _ := strconv.ParseFloat(s, 64)
	return v
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
