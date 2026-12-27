# Comparison and scope

Preflight Detect is an offline detection-engineering toolkit for agent/MCP telemetry: canonical events, behavioral rules, fixture replay, mutation checks and report/SIEM conversion. It is not an endpoint agent, a general SIEM or proof of compromise. Adjacent products' capabilities change; consult their own documentation for current behavior.

| Tool | Primary focus | Relationship |
|---|---|---|
| [Sigma](https://sigmahq.io/) | Generic, shareable log-signature format and conversion ecosystem | Complementary. Preflight Detect can emit Sigma documents for its catalog; conversion is heuristic and not a substitute for SIEM-specific validation. |
| Microsoft Sentinel / KQL | Cloud log analytics, scheduled queries and incident workflows | A destination and operating layer, not a replacement. Exported KQL must be tested against the actual table schema. |
| Splunk / SPL | Search, correlation and alerting over indexed telemetry | Complementary. Exported SPL is a starting point and is not validated against a live deployment. |
| EDR/runtime sensors | Host telemetry collection and response | Different layer. Preflight Detect analyzes supplied agent traces; it does not provide comprehensive process, kernel or containment coverage. |

The distinguishing workflow is versioned agent-specific detections with attack **and benign** fixtures, explicit coverage expectations and deterministic offline replay. Known limits and the receiver's security boundary are documented in the [threat model](threat-model.md) and [live receiver guide](live-receiver.md).
