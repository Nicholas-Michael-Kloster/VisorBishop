# VisorBishop

**Read-only Go fingerprinter for AI observability and ML lifecycle platforms, with version extraction, auth-posture classification, and optional 27-port IP-direct-shadow sweeps.**

Generic HTTP scanners identify open ports without distinguishing authenticated deployments from exposed trace stores. `VisorBishop` walks HTTP(S) targets through 20 platform probers, classifies each confirmed host into a five-state auth contract (`unauth`, `auth`, `info-leak`, `mixed`, `unknown`), and optionally sweeps 27 co-located service ports on the host IP.

```text
+-------------------------------------------------------------------+
|  INPUT: -t <url>  OR  -i <file | -> (URL or IP:port[\thostname])  |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|  Worker Pool (-c 16, -timeout 8s): 20 sequential platform probers |
|  AuthState: unauth | auth | info-leak | mixed | unknown           |
+---------------------------------+---------------------------------+
                                  |  (optional: -ip-shadow / -all)
                                  v
+-------------------------------------------------------------------+
|  IP-Direct-Shadow Sweep (27 co-located ports per literal IPv4)    |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|  OUTPUT: severity-sorted stdout | -json <file> | -csv <file>      |
+-------------------------------------------------------------------+
```

## Quick Start

Requires Go 1.22 or later.

```bash
git clone https://github.com/Nicholas-Michael-Kloster/VisorBishop.git
cd VisorBishop && go build -o bin/visorbishop ./cmd/visorbishop
./bin/visorbishop -t http://203.0.113.10:6006 -ip-shadow -json out.json
```

Batch and stdin modes:

```bash
# Scan a target list (one URL or bare IP:port per line; optional tab-separated Host/SNI)
./bin/visorbishop -i targets.txt -c 16 -timeout 8s -json out.json -csv out.csv

# Force the 27-port IP-shadow sweep even when no observability platform matches
./bin/visorbishop -i targets.txt -ip-shadow-all

# Install directly with go install
go install github.com/Nicholas-Michael-Kloster/VisorBishop/cmd/visorbishop@latest
```

## Platform Coverage (20 Active Probers)

`cmd/visorbishop/main.go` runs 20 platform probers in order until the first prober confirms a match:

| Tier | Platforms |
| :--- | :--- |
| **LLM Observability & Tracing** | Arize AI Phoenix (`arize-phoenix`), LangSmith (`langsmith`), Langfuse (`langfuse`), Helicone (`helicone`), Comet Opik (`comet-opik`), AgentOps (`agentops`), OpenLIT (`openlit`), Lunary (`lunary`), Pezzo (`pezzo`) |
| **Gateways, Evals & Prompt Builders** | LiteLLM (`litellm`), Promptfoo (`promptfoo`), Langflow (`langflow`), Dify (`dify`), Argilla (`argilla`) |
| **ML Lifecycle & Workflow Orchestration** | MLflow (`mlflow`), Weights & Biases (`wandb`), Kubeflow (`kubeflow`), PostHog (`posthog`), Prefect (`prefect`), Apache Airflow (`airflow`) |

Each finding records `platform`, `confirmed`, `version`, `auth` (`unauth`, `auth`, `info-leak`, `mixed`, `unknown`), `severity` (`critical`, `high`, `medium`, `low`, `info`, `none`), structured `indicators`, and `notes`.

## IP-Direct-Shadow Sweep (27 Co-Located Ports)

When `-ip-shadow` (confirmed platform hosts) or `-ip-shadow-all` (every literal IPv4 target) is enabled, `internal/probe/ipshadow.go` probes 27 co-located service ports concurrently per host IP:

```text
111   rpcbind        5432  postgresql     8025  mailhog        9100  node_exporter
1080  mailcatcher    5601  kibana         8086  influxdb       9200  elasticsearch
2049  nfs            5672  rabbitmq       8123  clickhouse     11211 memcached
3306  mysql          6333  qdrant         8501  streamlit      19530 milvus
4222  nats           6379  redis          9000  minio_api      27017 mongodb
5000  mlflow         7860  gradio         9090  prometheus
5044  logstash       8000  chromadb       9092  kafka
                                          9093  alertmanager
```

Sample output against a synthetic RFC 5737 test host:

```text
[CRITICAL] http://203.0.113.10:6006 - arize-phoenix v8.6.0
    note: GraphQL /graphql returns project list without auth (default-no-auth)
    note: IP-shadow: unauth prometheus on :9090
    shadow: prometheus on :9090 - Prometheus (unauth)
```

## CLI Flags

| Flag | Default | Effect |
| :--- | :--- | :--- |
| `-t <url>` | | Single target URL or `IP:port` |
| `-i <file>` | | Input file (one target per line; `-` for stdin; `#` comments ignored) |
| `-c <n>` | `16` | Concurrent worker count |
| `-timeout <dur>` | `8s` | Per-probe timeout |
| `-ip-shadow` | `false` | Run 27-port sweep on each confirmed platform IPv4 host |
| `-ip-shadow-all` | `false` | Run 27-port sweep on every literal IPv4 target |
| `-json <file>` | | Write structured JSON report |
| `-csv <file>` | | Write flat CSV summary |
| `-q` | `false` | Suppress per-target stderr progress lines |
| `-version` | | Print version (`0.1.7`) and exit |

## Failure Boundaries (What Is Not Claimed)

- **First-match prober order:** `probeTarget` stops after the first confirmed prober for a given target URL; reverse proxies multiplexing multiple platforms on one host:port report only the first confirmed prober.
- **Literal IPv4 requirement for `-ip-shadow`:** `isLikelyIP` restricts shadow sweeps to literal IPv4 target URLs; domain-name URLs do not trigger DNS resolution for shadow probing.
- **Read-only checks only:** Probes issue HTTP GETs, TCP banner/status checks (`INFO server` on Redis, `SELECT 1` on ClickHouse after `/ping`), and read-only GraphQL queries on Arize Phoenix. VisorBishop does not submit login credentials, fuzz endpoints, or modify target state.
- **Pipeline scripts:** Helper scripts in `scripts/` format output for downstream dashboards and ledgers and are not required to run the standalone Go binary.

## Verification

```bash
go vet ./...
go test -race ./...
go build -o bin/visorbishop ./cmd/visorbishop
```

## Authorized Use & Scope

Run `VisorBishop` only against infrastructure you own or have explicit written authorization to assess. Non-clinical computational security tooling only (`advisory_only=True`, `clinical_action_authorized=False`).

## Related Tools

- [aimap](https://github.com/Nicholas-Michael-Kloster/aimap) - AI/ML infrastructure fingerprint and deep-enumeration scanner
- [VisorGraph](https://github.com/Nicholas-Michael-Kloster/VisorGraph) - cert-pivot and topology recon graph engine
- [visorbait](https://github.com/Nicholas-Michael-Kloster/visorbait) - shared honeypot fleet classifier
- [spectral](https://github.com/Nicholas-Michael-Kloster/spectral) - deterministic AI/LLM artifact scanner

## License

[MIT](LICENSE)

---

*Nuclide Research |||*
