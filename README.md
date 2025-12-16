VPN / Tunnel Detector (L3/L4 heuristics)
========================================

Сенсор на Go для обнаружения VPN/туннелей по транспортным признакам (TTL, MSS/MTU, фрагментация, RTT/джиттер, TCP options, UDP-профиль). Работает оффлайн по PCAP и в live-режиме, отдаёт метрики Prometheus. В репо есть лаборатория на network namespaces и Docker-окружение.

## Архитектура
```
                 +----------------------+
                 |   config.yaml        |
                 +-----------+----------+
                             |
               +-------------v-------------+
               |        Sensor             |
               |  gopacket pcap/live       |
               +-------------+-------------+
                             |
               +-------------v-------------+
               |     Target Manager        |
               |  flow table + baselines   |
               |  (per src TTL/MSS/RTT)    |
               +-------------+-------------+
                             |
               +-------------v-------------+
               |     Response Analyzer     |
               |  Signals (10+ heuristics) |
               +-------------+-------------+
                             |
               +-------------v-------------+
               |     Result Aggregator     |
               | score -> verdict          |
               +-------------+-------------+
                             |
        +--------------------+--------------------+
        |                                         |
 +------v------+                        +---------v---------+
 | CLI (analyze|live|eval)              | Metrics (/metrics)|
 +-------------+                        +-------------------+
```
*Target Manager* ограничивает анализ первыми `N` пакетами/секундами на flow, ведёт baseline TTL/MSS/RTT для srcIP. *Probing Engine* (опционально, по умолчанию off) делает редкие ping в лабораторном режиме с rate-limit.

## Сигналы (Signals)
1. `ttl_initial_guess` — оценка initial TTL (64/128/255) и hops, баллы при `hops > threshold`.
2. `ttl_stability` — прыжки TTL в окне/baseline srcIP.
3. `mss_low` — SYN MSS < порога.
4. `mss_instability` — скачки MSS у srcIP.
5. `mtu_blackhole_symptoms` — ICMP frag-needed или фрагментация.
6. `ip_fragmentation_rate` — доля фрагментов в flow.
7. `synack_rtt_high` — RTT SYN->SYNACK выше порога.
8. `synack_rtt_jitter` — разброс RTT на коротком окне.
9. `tcp_options_fingerprint_rare` — редкие/denylist fingerprints SYN options (MSS/SACK/TS/WS/ECN).
10. `path_asymmetry_hint` — отличие RTT от baseline srcIP.
11. `udp_tunnel_candidate` — двунаправленный UDP с длительностью, долей малых пакетов, регулярностью и keepalive‑паттерном (порты 1194/443/53 усиливают сигнал).
12. `known_quic_exclusion` — если похоже на QUIC long-header на UDP/443, то снижает score (использует только первые байты).
13. `openvpn_udp_signature_hit` — минимальный DPI (1–2 байта) для OpenVPN UDP, включается отдельно.
14. `active_probe_rtt` — опциональный сигнал от ping (LAB_ACTIVE_PROBES).

Вердикты: `NONVPN`, `SUSPICIOUS_TUNNEL`, `VPN_LIKELY` по суммарному score и порогам.

## Конфигурация (пример `config.sample.yaml`)
```yaml
capture:
  interface: veth_r2r1
  snaplen: 65535
  bpf: "ip"
  prometheus_addr: ":9102"
analysis:
  max_packets_per_flow: 40
  max_duration_per_flow: 30s
  flow_expiry: 60s
  global_threshold_suspicious: 2.0
  global_threshold_likely: 3.5
  profile: dataset      # dataset/lab/prod; если задано, подставляются более чувствительные пороги
weights:
  ttl_initial_guess: 1.0
  ttl_stability: 0.6
  mss_low: 0.8
  mss_instability: 0.6
  mtu_blackhole_symptoms: 0.7
  ip_fragmentation_rate: 0.7
  synack_rtt_high: 0.9
  synack_rtt_jitter: 0.7
  tcp_options_fingerprint_rare: 1.2
  path_asymmetry_hint: 0.6
  udp_tunnel_candidate: 3.0
  openvpn_udp_signature_hit: 2.5
  known_quic_exclusion: -1.0
threshold:
  hop_estimate: 15
  ttl_delta: 10
  mss_low: 1200
  mss_delta: 200
  rtt_ms: 120
  rtt_jitter_ms: 50
  fragment_rate: 0.2
  mtu_blackhole_count: 1
  udp_duration_seconds: 20
  udp_small_packet_size: 160
  udp_regularity_score: 0.7
  udp_small_packet_ratio: 0.6
  udp_keepalive_min: 3
  asymmetry_ms: 80
fingerprints:
  rare:
    - "mss1460,sack,ts,ws64"
    - "mss1200,sack,ts,ws32,ecn"
  allowlist:
    - "mss1460,sack,ts,ws128"
output:
  log_path: "results.jsonl"
minimal_dpi: true
minimal_dpi_openvpn: true
```

## CLI
- PCAP оффлайн: `vpn-detector analyze --pcap pcaps/file.pcap --config config.sample.yaml --out results.jsonl`
- Live: `sudo vpn-detector live --config config.sample.yaml --iface veth_r2r1 --bpf 'ip' --out live.jsonl`
  - Метрики: `curl http://127.0.0.1:9102/metrics`
- Dataset eval: `vpn-detector eval --dataset testdata/dataset.jsonl --config config.sample.yaml --json`
- Быстрый pcap summary: `vpn-detector pcap summary --pcap pcaps/file.pcap --config config.sample.yaml`

## Лаборатория (network namespaces)
Топология: `ns_client -> ns_r1(sensor) -> ns_r2 -> ns_inet/ns_vpn`, в `ns_inet` крутится `python3 -m http.server 8080`.
- Поднять: `sudo scripts/lab_up.sh`
- Сценарии/PCAP: `sudo PCAP_DIR=pcaps scripts/lab_scenarios.sh`  
  baseline (HTTP без VPN), openvpn_udp (TLS туннель с keepalive), variation (netem+MTU+TTL)
- Остановить: `sudo scripts/lab_down.sh`
- Live демо: одна консоль `sudo scripts/live_run.sh` (sensor+metrics), другая `sudo scripts/live_traffic.sh` (генерирует baseline+VPN трафик).

## Docker / Makefile
- Собрать образ: `make docker-build` (image `vpn-detector:lab`).
- Шелл в контейнере с кодом из хоста: `make docker-shell` (alias `make run`).
- Лабы через контейнер: `make lab-up`, `make lab-scenarios`, `make lab-down`.
- Лабы внутри контейнера: `make lab-up-local`, `make lab-scenarios-local`, `make lab-down-local`.

## Тесты
```bash
GOCACHE=$(pwd)/.gocache go test ./...
```

## JSONL вывод
Каждая строка — verdict по flow:
```json
{
  "flow":{"a":{"ip":"10.10.0.2","port":12345},"b":{"ip":"10.30.0.2","port":80},"proto":"TCP"},
  "score":5.1,
  "verdict":"VPN_LIKELY",
  "signals":[{"name":"ttl_initial_guess","points":1,"evidence":"initial:60"}],
  "direction_stats":{"AtoB":{"packets":15,"bytes":1200},"BtoA":{"packets":12,"bytes":900}},
  "first_seen":"2024-01-01T00:00:00Z",
  "last_seen":"2024-01-01T00:00:02Z",
  "packet_count":30
}
```
