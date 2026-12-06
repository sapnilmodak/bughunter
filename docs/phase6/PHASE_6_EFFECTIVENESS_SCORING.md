# Effectiveness (`effectiveness/1`)

Only completed validations **with a stored evidence package** are counted.

| Measure | Formula |
|---|---|
| Detection success | DETECTED / (DETECTED + PARTIALLY_DETECTED + NOT_DETECTED) |
| Prevention success | PREVENTED / (PREVENTED + NOT_PREVENTED) |
| Response success | RESPONDED / (RESPONDED + RESPONSE_DELAYED + NOT_RESPONDED) |
| Telemetry completeness | expected events observed / expected events in conclusive tests |
| Validation coverage | techniques with a conclusive result / techniques in approved scenarios |
| Evidence completeness | completed with evidence / completed |
| Freshness | counted results from the last 90 days / counted |

Inconclusive and not-applicable counts are shown separately. Latencies report mean, median, maximum and sample count over validations that have both timestamps.

**Composite:** weights detection 0.35, prevention 0.25, telemetry 0.20, response 0.20; each dimension needs 5 conclusive samples; detection and telemetry are mandatory; other missing dimensions are excluded and listed, weights renormalized. Confidence: high (≥30 samples, all dimensions), medium (≥15), else low. History is stored per control after each completed validation. It is not the probability that the organization is secure.
