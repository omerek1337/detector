VPN / Tunnel Detector (L3/L4 Heuristics)
========================================

Исследовательский прототип для обнаружения VPN/туннелей по признакам среды передачи (TTL, MSS/MTU, фрагментация, RTT/джиттер, TCP options, UDP-профиль). Поддерживает оффлайн анализ PCAP и live-capture на одном Linux-хосте (network namespaces лаборатории). Минимальный DPI подключаем только опционально.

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
  udp_tunnel_candidate: 1.2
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
  min_score: 0.5
probing:
  enabled: false           # включайте только в lab
  rate_per_min: 10
  timeout: 800ms
  max_per_target: 2
minimal_dpi: false
minimal_dpi_openvpn: false
```

## Установка и сборка
```bash
go build ./cmd/vpn-detector
```
Бинарь `vpn-detector` появится в корне (или в `./cmd/vpn-detector` при указании `-o`).

## CLI
- `vpn-detector analyze --pcap path.pcap --out results.jsonl --config config.yaml`
  - Оффлайн PCAP -> JSONL verdicts (по flow).
- `vpn-detector live --iface veth_r2r1 --bpf 'ip' --out live.jsonl --config config.yaml`
  - Live capture через libpcap, пишет JSONL и отдаёт метрики на `/metrics`.
- `vpn-detector eval --dataset testdata/dataset.jsonl --config config.yaml`
  - Dataset JSONL (`{"label":"vpn|nonvpn|tunnel","pcap":"path.pcap"}`) -> confusion matrix, accuracy/precision/recall/F1 (`--json` для машинного вывода).
- `vpn-detector pcap summary --pcap file.pcap --config config.yaml`
  - Быстрая диагностика PCAP: распределение протоколов, топ портов, длительные UDP flow, число tunnel-like кандидатов, топ UDP flow по длительности.

### Метрики (Prometheus)
- `checks_total{verdict=...}`
- `vpn_detector_flows_total{proto=...}`
- `vpn_detector_udp_tunnel_candidates_total`
- `vpn_detector_openvpn_signature_hits_total`
- `vpn_detector_signals_total{name=...}`
- `vpn_detector_score_hist_bucket`
- `vpn_detector_errors_total{stage=...}`
Слушаются на `capture.prometheus_addr`, эндпоинт `/metrics`.

## Важное про точку наблюдения
Детект работает, только если видно внешний туннель (client -> VPN server). Если PCAP снят внутри туннеля, эвристики L3/L4 не сработают. Проверьте PCAP перед анализом:
```bash
vpn-detector pcap summary --pcap sample.pcap --config config.sample.yaml
vpn-detector analyze --pcap sample.pcap --config config.sample.yaml --out results.jsonl
```
Ищите двунаправленные UDP flow длительностью >20s, с малыми пакетами и регулярностью (outer OpenVPN/DTLS/DoH/QUIC).

## Лабораторный стенд (network namespaces)
Скрипты в `scripts/` (требуется root):
1) Поднять стенд:
```bash
sudo scripts/lab_up.sh
```
Топология: `ns_client -> ns_r1(sensor) -> ns_r2 -> ns_inet/ns_vpn`. В `ns_inet` стартует `python3 -m http.server 8080`.

2) Сценарии и генерация PCAP:
```bash
sudo PCAP_DIR=pcaps scripts/lab_scenarios.sh
```
Создаёт PCAPы:
- `baseline.pcap` — обычный curl без VPN.
- `openvpn_udp.pcap` — static-key OpenVPN (если установлен openvpn).
- `variation.pcap` — с netem (delay/loss/reorder), уменьшенным MTU и TTL.

3) Остановка:
```bash
sudo scripts/lab_down.sh
```

### Сбор датасета и eval
```bash
PCAP_DIR=pcaps scripts/lab_scenarios.sh
cat > testdata/dataset.jsonl <<'EOF'
{"label":"nonvpn","pcap":"pcaps/baseline.pcap"}
{"label":"vpn","pcap":"pcaps/openvpn_udp.pcap"}
{"label":"tunnel","pcap":"pcaps/variation.pcap"}
EOF
./vpn-detector eval --dataset testdata/dataset.jsonl --config config.sample.yaml --json
```

### Offline анализ PCAP
```bash
./vpn-detector analyze --pcap pcaps/baseline.pcap --out results.jsonl --config config.sample.yaml
```

### Live capture
```bash
sudo ./vpn-detector live --config config.sample.yaml --out live.jsonl
# метрики
curl http://localhost:9102/metrics
```

## Минимальный DPI
По умолчанию выключен (`minimal_dpi: false`). Если включить, добавится `known_quic_exclusion` (UDP/443 long-header) для снижения FP на QUIC. Для OpenVPN UDP можно дополнительно включить `minimal_dpi_openvpn: true`, тогда будет использоваться безопасная сигнатура первых байт (`openvpn_udp_signature_hit`, вес настраивается).

## Активные пробы (LAB_ACTIVE_PROBES)
`probing.enabled: true` включает редкие `ping` (rate-limit и `max_per_target`) для сигнала `active_probe_rtt`. Использовать только в контролируемой лаборатории; по умолчанию выключено.

## Тесты
```bash
GOCACHE=$(pwd)/.gocache go test ./...
```
Покрывают парсинг пакетов (TTL/MSS/options/fragment), срабатывание сигналов и scoring.

## Формат JSONL вывода
Каждая строка — `Verdict`:
```json
{
  "flow":{"a":{"ip":"10.10.0.2","port":12345},"b":{"ip":"10.30.0.2","port":80},"proto":"TCP"},
  "score":5.1,
  "verdict":"VPN_LIKELY",
  "suspicious_threshold":2.0,
  "likely_threshold":3.5,
  "signals":[{"name":"ttl_initial_guess","value":20,"weight":1,"points":1,"evidence":"initial:60"}, ...],
  "direction_stats":{"AtoB":{"packets":15,"bytes":1200,"small_packets":5},"BtoA":{"packets":12,"bytes":900,"small_packets":4}},
  "first_seen":"2024-01-01T00:00:00Z",
  "last_seen":"2024-01-01T00:00:02Z",
  "packet_count":30
}
```
