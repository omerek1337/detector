package eval

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"vpn-detector/internal/analyzer"
	"vpn-detector/internal/config"
	"vpn-detector/internal/metrics"
	"vpn-detector/internal/model"
	"vpn-detector/internal/runner"
	"vpn-detector/internal/target"
)

// Sample describes evaluation item.
type Sample struct {
	Label string       `json:"label"`
	PCAP  string       `json:"pcap"`
	Input *InlineInput `json:"input,omitempty"`
}

// InlineInput allows feeding observations without PCAP.
type InlineInput struct {
	Flow         model.FlowKeyNormalized `json:"flow"`
	Observations []model.Observation     `json:"observations"`
}

// Result aggregates metrics.
type Result struct {
	Total     int                       `json:"total"`
	Accuracy  float64                   `json:"accuracy"`
	Precision float64                   `json:"precision"`
	Recall    float64                   `json:"recall"`
	F1        float64                   `json:"f1"`
	Confusion map[string]map[string]int `json:"confusion"`
}

// EvaluateDataset runs evaluation over JSONL dataset.
func EvaluateDataset(ctx context.Context, cfg config.Config, path string) (Result, error) {
	f, err := os.Open(path)
	if err != nil {
		return Result{}, fmt.Errorf("open dataset: %w", err)
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 1024), 1024*1024)

	confusion := map[string]map[string]int{}
	increase := func(actual, predicted string) {
		if _, ok := confusion[actual]; !ok {
			confusion[actual] = map[string]int{}
		}
		confusion[actual][predicted]++
	}

	var total, correct, tp, fp, fn int

	for scanner.Scan() {
		var s Sample
		line := scanner.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		if err := json.Unmarshal(line, &s); err != nil {
			return Result{}, fmt.Errorf("parse dataset line %d: %w", total+1, err)
		}
		pred, err := classifySample(ctx, cfg, s)
		if err != nil {
			return Result{}, fmt.Errorf("evaluate sample %d: %w", total+1, err)
		}
		total++
		if pred == strings.ToUpper(s.Label) {
			correct++
		}
		if s.Label == "vpn" || s.Label == "VPN_LIKELY" || s.Label == "vpn_likely" {
			if pred == "VPN_LIKELY" {
				tp++
			} else {
				fn++
			}
		} else {
			if pred == "VPN_LIKELY" {
				fp++
			}
		}
		increase(strings.ToUpper(s.Label), pred)
	}
	if err := scanner.Err(); err != nil {
		return Result{}, fmt.Errorf("read dataset: %w", err)
	}

	return Result{
		Total:     total,
		Accuracy:  ratio(correct, total),
		Precision: ratio(tp, tp+fp),
		Recall:    ratio(tp, tp+fn),
		F1:        f1(tp, fp, fn),
		Confusion: confusion,
	}, nil
}

func classifySample(ctx context.Context, cfg config.Config, s Sample) (string, error) {
	var pred string
	if s.PCAP != "" {
		m := metrics.New()
		writer := io.Discard
		r := runner.New(cfg, m, writer)
		r.OnVerdict = func(v model.Verdict) {
			if v.Score > 0 && v.Score >= cfg.Analysis.GlobalThresholdLikely {
				pred = "VPN_LIKELY"
			} else if v.Score >= cfg.Analysis.GlobalThresholdSuspicious && pred == "" {
				pred = "SUSPICIOUS_TUNNEL"
			} else if pred == "" {
				pred = v.Verdict
			}
		}
		if err := r.AnalyzePCAP(ctx, s.PCAP); err != nil {
			return "", err
		}
		if pred == "" {
			pred = "NONVPN"
		}
		return pred, nil
	}
	if s.Input != nil {
		manager := target.New(cfg.Analysis, cfg.Threshold)
		an := analyzer.New(cfg, manager)
		for _, obs := range s.Input.Observations {
			state, final := manager.UpsertFlow(obs)
			if final {
				v := an.Evaluate(state)
				if v.Score >= cfg.Analysis.GlobalThresholdLikely {
					return "VPN_LIKELY", nil
				} else if v.Score >= cfg.Analysis.GlobalThresholdSuspicious {
					pred = "SUSPICIOUS_TUNNEL"
				} else {
					pred = "NONVPN"
				}
			}
		}
		if pred == "" {
			// flush
			for _, st := range manager.Flush() {
				v := an.Evaluate(st)
				pred = v.Verdict
			}
		}
		if pred == "" {
			pred = "NONVPN"
		}
		return pred, nil
	}
	return "", fmt.Errorf("sample missing pcap or input")
}

func ratio(num, den int) float64 {
	if den == 0 {
		return 0
	}
	return float64(num) / float64(den)
}

func f1(tp, fp, fn int) float64 {
	precision := ratio(tp, tp+fp)
	recall := ratio(tp, tp+fn)
	if precision+recall == 0 {
		return 0
	}
	return 2 * (precision * recall) / (precision + recall)
}
