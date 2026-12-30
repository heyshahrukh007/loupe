# Product brief: multi-tenant project workspace

## Business goal

Create a web-based SaaS product that lets organizations plan and track work across projects. The first release should provide a coherent foundation that can grow without introducing unnecessary distributed-system complexity.

## Users and roles

- A person can create a personal workspace and can belong to multiple organizations.
- An organization has an owner or administrator and regular members.
- Organization administrators manage membership and billing.
- Members collaborate on projects and tasks within the organizations where they belong.

## Core capabilities

- Create and manage organizations and projects.
- Invite, remove and manage organization members.
- Create, assign, update and comment on tasks.
- Search and filter projects and tasks.
- Notify members about relevant task and membership changes.
- Manage an organization subscription.
- Provide an audit history for important organization and project actions.

## Key business rules

- A user must never read or modify another organization's private data without membership and permission.
- Subscription ownership belongs to the organization, not an individual project member.
- Task assignment and project access must respect organization membership.
- Important administrative and billing changes must be auditable.

## Product constraints

- Web-first initial release.
- No existing application implementation is supplied.
- No specific programming language, database, cloud provider or architectural style is mandated.
- The design should be implementable incrementally by a small engineering team.

## Explicitly undecided

Expected active users, peak concurrency, request/event volume, latency objectives, availability target, data retention, RTO/RPO, data residency, compliance obligations, infrastructure budget, exact delivery date and team size have not been supplied. Do not invent numeric targets for these.
