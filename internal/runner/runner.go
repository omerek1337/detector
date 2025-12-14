package runner

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"time"

	"vpn-detector/internal/analyzer"
	"vpn-detector/internal/config"
	"vpn-detector/internal/metrics"
	"vpn-detector/internal/model"
	"vpn-detector/internal/probing"
	"vpn-detector/internal/sensor"
	"vpn-detector/internal/target"
)

// AnalyzerRunner glues capture and scoring.
type AnalyzerRunner struct {
	cfg       config.Config
	manager   *target.Manager
	analyzer  *analyzer.Analyzer
	metrics   *metrics.Metrics
	writer    io.Writer
	prober    *probing.Prober
	OnVerdict func(model.Verdict)
	buffer    []model.Verdict
}

// New creates a runner.
func New(cfg config.Config, m *metrics.Metrics, w io.Writer) *AnalyzerRunner {
	manager := target.New(cfg.Analysis, cfg.Threshold)
	return &AnalyzerRunner{
		cfg:      cfg,
		manager:  manager,
		analyzer: analyzer.New(cfg, manager),
		metrics:  m,
		writer:   w,
		prober:   probing.New(cfg.Probing),
	}
}

// AnalyzePCAP processes an offline file.
func (r *AnalyzerRunner) AnalyzePCAP(ctx context.Context, path string) error {
	obsCh := make(chan model.Observation, 256)
	errCh := make(chan error, 1)
	go func() {
		errCh <- sensor.StreamPCAP(ctx, path, obsCh)
	}()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-errCh:
			if err != nil {
				r.metrics.IncError("pcap")
				return err
			}
			// end of stream
			r.flushAll()
			r.flushBuffer()
			return nil
		case obs := <-obsCh:
			r.handleObservation(obs)
		}
	}
}

// AnalyzeLive processes live capture.
func (r *AnalyzerRunner) AnalyzeLive(ctx context.Context) error {
	obsCh := make(chan model.Observation, 1024)
	errCh := make(chan error, 1)
	go func() {
		errCh <- sensor.StreamLive(ctx, r.cfg.Capture.Interface, r.cfg.Capture.Snaplen, r.cfg.Capture.BPF, obsCh)
	}()
	expire := r.cfg.Analysis.FlowExpiry.Duration()
	if expire <= 0 {
		expire = time.Minute
	}
	expireTicker := time.NewTicker(expire / 2)
	defer expireTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-errCh:
			if err != nil {
				r.metrics.IncError("live")
				return err
			}
			r.flushAll()
			return nil
		case <-expireTicker.C:
			for _, st := range r.manager.Expire(time.Now()) {
				r.emit(st)
			}
		case obs := <-obsCh:
			r.handleObservation(obs)
		}
	}
}

func (r *AnalyzerRunner) handleObservation(obs model.Observation) {
	state, final := r.manager.UpsertFlow(obs)
	if final {
		r.emit(state)
	}
}

func (r *AnalyzerRunner) flushAll() {
	for _, st := range r.manager.Flush() {
		r.emit(st)
	}
}

func (r *AnalyzerRunner) emit(state *model.FlowState) {
	verdict := r.analyzer.Evaluate(state)
	if sig := r.prober.MaybeProbe(context.Background(), state.Flow); sig != nil {
		verdict.Signals = append(verdict.Signals, *sig)
		verdict.Score += sig.Points
		verdict.Verdict = verdictLabel(verdict.Score, r.cfg)
	}
	r.metrics.IncVerdict(verdict.Verdict)
	r.metrics.IncFlowProto(state.Flow.Proto)
	r.metrics.ObserveScore(verdict.Score)
	for _, sig := range verdict.Signals {
		if sig.Points != 0 {
			r.metrics.IncSignal(sig.Name)
			if sig.Name == "udp_tunnel_candidate" && sig.Points > 0 {
				r.metrics.IncUDPTunnel()
			}
			if sig.Name == "openvpn_udp_signature_hit" && sig.Points > 0 {
				r.metrics.IncOpenVPNHit()
			}
		}
	}
	if verdict.Score >= r.cfg.Output.MinScore {
		if r.cfg.Output.TopK > 0 {
			r.buffer = append(r.buffer, verdict)
		} else {
			enc := json.NewEncoder(r.writer)
			_ = enc.Encode(verdict)
		}
	}
	if r.OnVerdict != nil {
		r.OnVerdict(verdict)
	}
}

func (r *AnalyzerRunner) flushBuffer() {
	if r.cfg.Output.TopK <= 0 || len(r.buffer) == 0 {
		return
	}
	limit := r.cfg.Output.TopK
	sort.Slice(r.buffer, func(i, j int) bool {
		return r.buffer[i].Score > r.buffer[j].Score
	})
	if len(r.buffer) > limit {
		r.buffer = r.buffer[:limit]
	}
	enc := json.NewEncoder(r.writer)
	for _, v := range r.buffer {
		_ = enc.Encode(v)
	}
	r.buffer = nil
}

func verdictLabel(score float64, cfg config.Config) string {
	if score >= cfg.Analysis.GlobalThresholdLikely {
		return "VPN_LIKELY"
	}
	if score >= cfg.Analysis.GlobalThresholdSuspicious {
		return "SUSPICIOUS_TUNNEL"
	}
	return "NONVPN"
}

// FileWriter opens output file or stdout.
func FileWriter(path string) (io.Writer, func(), error) {
	if path == "" || path == "-" {
		return os.Stdout, func() {}, nil
	}
	f, err := os.Create(path)
	if err != nil {
		return nil, func() {}, fmt.Errorf("open output: %w", err)
	}
	return f, func() { _ = f.Close() }, nil
}
