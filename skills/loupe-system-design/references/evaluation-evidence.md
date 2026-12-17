# Design evaluation and evidence

Load this reference when producing findings or design trade-offs. Cite inventory entries and narrow source ranges. Do not restate source files already recorded in the inventory.

For each consequential decision: state the requirement, describe current/proposed option, identify viable alternatives, compare complexity/cost/performance/reliability/security/operability/migration effort, state assumptions and recommend only when evidence supports a preference.

Avoid default answers such as microservices, Kafka, Kubernetes, NoSQL or sharding. Evaluate the requirement each technology solves and its operational cost.

## Evidence vocabulary
- **verified** — directly observed in source, configuration, supplied document or authoritative runtime evidence.
- **inferred** — supported by multiple observations but not directly stated.
- **assumed** — temporary premise used for analysis; state it explicitly.
- **unknown** — insufficient evidence or inaccessible scope.

## Finding structure
Each significant finding includes stable ID, category, title, severity (critical/high/medium/low/info), confidence (high/medium/low), evidence classification, source references (path/line, document heading/page, diagram node, or inventory entry), observation, impact and affected quality attribute, recommendation, trade-offs, validation steps, and status.

Severity measures impact; confidence measures evidence strength. Never treat them as the same score. Verified requires directly inspected evidence. Inferred requires supporting observations. Assumed must be disclosed. Unknown means insufficient evidence. Use `needs-validation` for plausible but unconfirmed concerns. Cite narrow source ranges. Never fabricate source paths, line numbers, metrics, deployment facts, or operational requirements. Naming conventions alone are not proof. Separate severity from confidence and merge duplicate symptoms with one root cause. Do not report a best-practice preference as a defect without a concrete scenario. Do not treat missing inspection as proof that a component, risk, or capability is absent.
