# Statistics, Event Detection, and Report Methodology

## Statistical Formulas (`internal/statistics`)

All numeric summaries (`Mean`, `Median`, `Min`, `Max`, `P95`, `StdDev`, `MeanAbsDiff`) operate strictly on samples with `Status == "ok"`.

- **Availability (%)**: `100 * count(ok) / total_samples`. Unavailable, unsupported, permission-denied, timeout, and error counts are tracked separately.
- **P95 Latency**: Nearest-rank 95th percentile (`sorted[ceil(0.95 * N) - 1]`).
- **Latency Variation (`MeanAbsDiff`)**: Mean absolute difference between consecutive valid samples:
  `mean(|x[i] - x[i-1]|)`.
  NetWatch explicitly calls this consecutive latency variation rather than RFC 3550 RTP jitter, which requires RTP packet timestamps and exponential smoothing.
- **Packet Loss (%)**:
  `Attempted = count(ok) + count(timeout) + count(error)`
  `Lost = count(timeout) + count(error)`
  `LossPct = 100 * Lost / Attempted` (or `N/A` if `Attempted == 0`).
  Probes with `unsupported`, `unavailable`, or `permission_denied` are excluded from the denominator so missing permissions or disabled external probes are never misreported as network packet loss.
- **Location Aggregations & Visits**:
  - `LocationStats` aggregates all samples across every visit sharing a location label.
  - `VisitStats` preserves individual visit windows (`Visit #1`, `Visit #2`, ...) so returning to a room after changing orientation or roaming remains observable.

## Deterministic Event Detection (`internal/events`)

Events use debouncing (consecutive sample counts) and hysteresis (separate trigger and clear thresholds) to prevent warning spam near boundary values:

| Event | Trigger Rule (Defaults) | Clear Rule |
|---|---|---|
| `connection_loss` / `connection_restored` | `3` consecutive `offline` samples | `1` reachable sample (`DurationMs` recorded) |
| `weak_signal_start` / `weak_signal_end` | `3` consecutive RSSI `<= -72 dBm` | `3` consecutive RSSI `>= -67 dBm` |
| `high_latency_start` / `high_latency_end` | `3` consecutive GW `>= 30 ms` or Ext `>= 100 ms` | `3` consecutive GW `<= 20 ms` and Ext `<= 80 ms` |
| `packet_loss_start` / `packet_loss_end` | Rolling window (`10` attempted probes) loss `>= 10%` (`>= 2` lost) | Rolling loss `<= 2%` |
| `dns_failure_start` / `dns_failure_end` | `2` consecutive failed/timed-out DNS probes | `1` successful DNS lookup |
| `ap_roam` | BSSID changed while associated | Instant state event |
| `network_change` | Connected SSID changed while associated (`NetworkChangeCount`) | Instant state event |
| `interface_change` / `route_change` | Default route interface, gateway IP, or gateway MAC changed (`GatewayChangeCount`) | Instant state event |
| `wan_failover_candidate` | Route/interface + gateway or public IP shifted | Always framed as a candidate observation, never confirmed failover |
| `recording_gap` | Elapsed tick jump `> 2.5x` sampling interval | Instant gap marker |

Session summaries also compute deduplicated encounter-order lists from valid (`Status == "ok"`, excluding `Unknown`) observations: `ObservedSSIDs`, `ObservedSecurity`, `ObservedAPVendors`, `ObservedGateways`, and `ObservedRouters` (reporting hardware maker/model alongside its provenance source without ever guessing router models from MAC prefixes).

## Observations vs. Potential Explanations

- **Observations** report strictly measured facts (e.g., `"Garage recorded the weakest average wireless signal (-81.0 dBm) vs Office (-45.5 dBm)."`).
- **Potential Explanations** state carefully hedged hypotheses tied to co-occurring evidence (e.g., separating low gateway RTT + high external RTT as consistent with upstream transit delay vs elevated gateway RTT during weak RSSI as consistent with local RF degradation).
- **Session Comparison Warnings**: `netwatch compare` warns when probe targets, sampling intervals, probe modes, interfaces, or synthetic-vs-real flags differ, and reminds users that session-local AP pseudonyms (`AP-01`) cannot be assumed identical across separate sessions.
