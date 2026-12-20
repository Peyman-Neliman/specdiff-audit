# Inference API SLA Specification (v1)

Baseline production latency and availability targets for Q3.

| endpoint | p50_ms | p99_ms | uptime_pct | region |
| :--- | ---: | ---: | ---: | :--- |
| /v1/chat | 42 | 180 | 99.95% | us-east |
| /v1/embed | 14 | 45 | 99.99% | us-east |
| /v1/rerank | 28 | 95 | 99.95% | us-east |
