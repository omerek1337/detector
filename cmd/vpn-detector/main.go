package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"vpn-detector/internal/config"
	"vpn-detector/internal/eval"
	"vpn-detector/internal/metrics"
	pcapsum "vpn-detector/internal/pcap"
	"vpn-detector/internal/runner"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	switch os.Args[1] {
	case "analyze":
		analyzeCmd(os.Args[2:])
	case "live":
		liveCmd(os.Args[2:])
	case "eval":
		evalCmd(os.Args[2:])
	case "pcap":
		pcapCmd(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown command %s\n", os.Args[1])
		usage()
		os.Exit(1)
	}
}

func usage() {
	fmt.Println("vpn-detector <analyze|live|eval|pcap summary> [flags]")
}

func analyzeCmd(args []string) {
	fs := flag.NewFlagSet("analyze", flag.ExitOnError)
	configPath := fs.String("config", "config.yaml", "config path (YAML/JSON)")
	pcapPath := fs.String("pcap", "", "pcap file to analyze")
	outPath := fs.String("out", "results.jsonl", "output JSONL path (or - for stdout)")
	fs.Parse(args)
	if *pcapPath == "" {
		fmt.Fprintln(os.Stderr, "--pcap is required")
		os.Exit(1)
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load config: %v\n", err)
		os.Exit(1)
	}
	writer, closeFn, err := runner.FileWriter(*outPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "output: %v\n", err)
		os.Exit(1)
	}
	defer closeFn()

	m := metrics.New()
	r := runner.New(cfg, m, writer)
	ctx := context.Background()
	if err := r.AnalyzePCAP(ctx, *pcapPath); err != nil {
		fmt.Fprintf(os.Stderr, "analyze: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("done. metrics:")
	fmt.Println(m.RenderPrometheus())
}

func liveCmd(args []string) {
	fs := flag.NewFlagSet("live", flag.ExitOnError)
	configPath := fs.String("config", "config.yaml", "config path")
	outPath := fs.String("out", "live.jsonl", "output JSONL path (or - for stdout)")
	bpf := fs.String("bpf", "", "override BPF filter")
	iface := fs.String("iface", "", "override interface from config")
	fs.Parse(args)

	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load config: %v\n", err)
		os.Exit(1)
	}
	if *bpf != "" {
		cfg.Capture.BPF = *bpf
	}
	if *iface != "" {
		cfg.Capture.Interface = *iface
	}
	writer, closeFn, err := runner.FileWriter(*outPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "output: %v\n", err)
		os.Exit(1)
	}
	defer closeFn()

	m := metrics.New()
	r := runner.New(cfg, m, writer)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		mux := http.NewServeMux()
		mux.Handle("/metrics", m.Handler())
		_ = http.ListenAndServe(cfg.Capture.PrometheusAddr, mux)
	}()

	fmt.Printf("live capture on %s bpf='%s'\n", cfg.Capture.Interface, cfg.Capture.BPF)
	if err := r.AnalyzeLive(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "live: %v\n", err)
		os.Exit(1)
	}
}

func evalCmd(args []string) {
	fs := flag.NewFlagSet("eval", flag.ExitOnError)
	configPath := fs.String("config", "config.yaml", "config path")
	dataset := fs.String("dataset", "", "dataset JSONL path")
	jsonOut := fs.Bool("json", false, "print JSON")
	fs.Parse(args)

	if *dataset == "" {
		fmt.Fprintln(os.Stderr, "--dataset is required")
		os.Exit(1)
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load config: %v\n", err)
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	res, err := eval.EvaluateDataset(ctx, cfg, *dataset)
	if err != nil {
		fmt.Fprintf(os.Stderr, "eval: %v\n", err)
		os.Exit(1)
	}
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return
	}
	fmt.Printf("total=%d accuracy=%.3f precision=%.3f recall=%.3f f1=%.3f\n", res.Total, res.Accuracy, res.Precision, res.Recall, res.F1)
	for actual, preds := range res.Confusion {
		for pred, count := range preds {
			fmt.Printf("confusion[%s][%s]=%d\n", actual, pred, count)
		}
	}
}

func pcapCmd(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "pcap subcommand required (summary)")
		os.Exit(1)
	}
	switch args[0] {
	case "summary":
		pcapSummaryCmd(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown pcap subcommand %s\n", args[0])
		os.Exit(1)
	}
}

func pcapSummaryCmd(args []string) {
	fs := flag.NewFlagSet("pcap summary", flag.ExitOnError)
	pcapPath := fs.String("pcap", "", "pcap file")
	top := fs.Int("top", 10, "top N ports/flows")
	configPath := fs.String("config", "config.yaml", "config path for thresholds")
	fs.Parse(args)
	if *pcapPath == "" {
		fmt.Fprintln(os.Stderr, "--pcap required")
		os.Exit(1)
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load config: %v\n", err)
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	summary, err := pcapsum.Summarize(ctx, cfg, *pcapPath, *top)
	if err != nil {
		fmt.Fprintf(os.Stderr, "summary: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Protocols (packets): %v\n", summary.ProtoPackets)
	fmt.Printf("Top TCP dst ports: %v\n", summary.TCPDstPorts)
	fmt.Printf("Top UDP dst ports: %v\n", summary.UDPDstPorts)
	fmt.Printf("UDP flows duration >= %ds: %d\n", cfg.Threshold.UDPDurationSeconds, summary.UDPFlowsLong)
	fmt.Printf("UDP tunnel-like candidates: %d\n", summary.UDPTunnelCandidates)
	fmt.Println("Top UDP flows:")
	for i, f := range summary.TopUDPFlows {
		fmt.Printf("  %d) %s:%d<->%s:%d proto=%s duration=%s pkts:%d/%d bytes:%d/%d small_ratio=%.2f reg=%.2f\n",
			i+1,
			f.Key.A.IP, f.Key.A.Port, f.Key.B.IP, f.Key.B.Port, f.Key.Proto,
			f.Duration.Truncate(time.Millisecond),
			f.PacketsUp, f.PacketsDown,
			f.BytesUp, f.BytesDown,
			f.SmallRatio, f.Regularity,
		)
	}
}
