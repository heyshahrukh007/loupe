# Diagrams and report format

Load this reference when emitting a report or diagrams. Default report level is **standard**.

Use Mermaid source by default. Generate only diagrams supported by evidence and useful to the question: context, component/dependency, sequence, ER (only with schema evidence), or deployment (only with deployment evidence). Do not generate every C4 level automatically. Architecture kept for the record goes in `.loupe/c4-context.md` / `.loupe/c4-container.md` (evidence-cited or marked uncertain; see [c4-quality-scenarios](c4-quality-scenarios.md)), not only in the report. Do not emit an ER or deployment diagram without that evidence.

Label nodes with known responsibilities and edges with verified protocol/sync semantics. Mark inferred relationships and unknowns. Avoid secrets, credentials, private hostnames and sensitive payloads. Split large diagrams by capability/flow. Uninspected areas must not appear as completed analysis.

Generic illustration (not a claim about an inspected system):
```mermaid
flowchart LR
  Client[Client] -->|HTTPS| API[API application]
  API -->|SQL| DB[(Primary database)]
  API -.->|External dependency - verify| Vendor[External service]
```

## Report levels
Cite inventory evidence once. Do not repeat the same source facts in later sections. Never omit a material risk to shorten the report.

**Summary**
- Overall assessment, including mode, depth, and scope.
- Top architectural concerns.
- Important unknowns.
- Recommended next steps.

**Standard**
- Architecture overview.
- Inspection limits and important unknowns. Do not present uninspected areas as complete.
- Relevant diagrams.
- Prioritized findings with evidence and recommendations.
- Open questions.

**Detailed**
- Complete relevant evidence and inspection limitations.
- Component and dependency analysis.
- Critical flow breakdowns.
- Design trade-offs.
- Scalability and reliability analysis when those questions are in scope.
- Mermaid diagrams.
- Validation and migration plans (tests, load/failure simulations, deployment checks, stakeholder decisions). Shorter reports must still keep material risks.
