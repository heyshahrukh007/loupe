---
description: Design a new system, analyze an existing architecture, evaluate a proposed design, or compare intent with implementation
---

Follow `skills/loupe-system-design/SKILL.md`.

- `/loupe-design existing` — reconstruct and evaluate current implementation.
- `/loupe-design proposed` — evaluate or critique a design already described in requirements, RFCs, documents or diagrams.
- `/loupe-design greenfield` — create a new architecture from a product brief and constraints; do not claim it is implemented.
- `/loupe-design compare` — compare design intent with inspected implementation.
- `/loupe-design` — ask one concise question if mode or scope is missing. Greenfield should ask for the product goal only when no brief or goal is available in the conversation or supplied artifacts.
- Depth: `focused`, `standard` (default), or `deep`. Independent of mode. Report default is `standard`.
- Examples: `/loupe-design existing focused summary`, `/loupe-design proposed standard`, `/loupe-design greenfield standard`, `/loupe-design greenfield deep detailed`, `/loupe-design compare deep detailed`.

Greenfield must build a traceable requirement register, compare viable architecture options, record decisions and assumptions, identify blocking questions, assess design readiness, and provide a validation and implementation plan. Do not invent numeric NFRs or claim production readiness without implementation evidence.

Read-only by default. Produce evidence-backed or explicitly proposed Mermaid/Markdown deliverables where useful.
