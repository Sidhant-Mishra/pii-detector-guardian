Deployment Proposal — Project Guardian 2.0
Summary

A hybrid PII detection and redaction framework that combines deterministic regex rules with optional NER-based ML models for unstructured inputs. The system runs at multiple enforcement points: API Gateway plugins, service mesh sidecars, and log processing DaemonSets, with an SDK for developer adoption.

Placement and Rationale

Edge / Ingress (API Gateway Plugin)

Where: Integrated at the API gateway (e.g., Envoy, Kong, AWS API Gateway) as a plugin or filter.

Why: Ensures PII is blocked or sanitized before entering backend systems or external logs.

Pros: Centralized enforcement; prevents leaks at the perimeter.

Cons: Requires tuning to reduce false positives; ML models may be too heavy for inline use.

Service Mesh Sidecar (Optional)

Where: Sidecars (Istio, Linkerd) deployed alongside services to monitor and sanitize east–west traffic.

Why: Captures internal leaks, especially from legacy systems that cannot integrate with gateway plugins.

DaemonSet for Logs / Batch Pipelines

Where: Lightweight DaemonSet (Kubernetes) or plugin for log collectors (Fluentd, Logstash).

Why: Protects log pipelines by redacting PII before data reaches storage, monitoring, or SIEM tools.

Developer Tools / SDK

Where: Lightweight SDKs for Python/Node integrated directly in application code.

Why: Offers developers low-latency, in-process redaction for performance-critical services.

Architecture

Primary Flow:
Request passes through API Gateway → regex-based checks → pass/redact/flag → if unstructured data is suspected, sample content is sent to async NER service → redact and forward.

Secondary Flow:
Sidecar redaction for internal traffic; DaemonSet for logs.

Model Hosting:
NER models hosted in a scalable inference service (Kubernetes HPA), with caching and rate-limiting to minimize overhead.

Latency & Scalability

In-path operations: Deterministic regex checks (sub-millisecond per field).

ML inference: Offloaded to async/sampled pipeline (e.g., 1% traffic or triggered by heuristics).

Performance strategy: Use caching for repeated payload patterns and limit expensive model calls.

Cost-Effectiveness

Favor open-source or distilled NER models (CPU-friendly).

Centralized rule configuration (via feature flags) for fast updates without redeployment.

Sampling + caching to reduce inference costs.

Integration & Rollout Plan

Phase 1: Non-blocking mode — plugin only logs detections/redactions.

Phase 2: After tuning (2–4 weeks), enable redaction/blocking at the gateway.

Phase 3: Gradual rollout of Sidecar and DaemonSet components for internal services.

Logging & Compliance

Log only metadata (hashes, rule-ID, model version, redaction reason).

Never log raw PII.

Maintain an auditable trail for compliance and investigations.

Security

All redaction components isolated and authenticated; encrypted in transit.

Only redacted data is stored long-term.

If unredacted data is temporarily required for debugging, enforce strict TTL and secured access.

Conclusion

Project Guardian 2.0 provides a layered, flexible defense: Gateway, Sidecar, DaemonSet, and SDK. This ensures coverage across ingress, east–west traffic, and logs — while keeping costs and latency under control by reserving ML-based detection for high-risk or sampled data.