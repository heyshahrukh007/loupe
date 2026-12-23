# Insecure-defaults checklist

- [ ] Corpus validated (`corpus-check.js validate` exit 0), or sweep aborted with a named gap
- [ ] Derived stack patterns written from this stack's config shapes; empty list recorded as `derived-stack-patterns` gap, not clean
- [ ] Candidates collected unclassified, deduplicated `category:file:line`, no severity assigned at collection
- [ ] Every candidate verified starting refuted, killing steps in order, first kill stops
- [ ] Reachable-in-production kills cite build/packaging/entry-point evidence, not assumption
- [ ] Override kills cite the overriding file:line; env-dependent overrides treated as step 5, not kills
- [ ] Skip-when kills match a category reference condition with evidence
- [ ] Survivors cite the security-decision sink file:line (signature check, header, TLS peer, cookie, role write, scope check)
- [ ] "Deployment supplies the var" lowered severity only; finding kept, trigger named
- [ ] Incomplete traces refuted as incomplete; uninspected code recorded as coverage gap, run partial
- [ ] Findings tagged with the category CWE; family reported once with every site
- [ ] No raw secret literal copied into candidates, findings, or chat
