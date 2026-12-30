'use strict';

// Shared findings.json schema, validation, and stable fingerprints.
// Zero dependencies. Used by the findings consumers (validate-findings,
// findings-to-sarif, baseline, design, scanner-leads, pr-ledger,
// boundaries, coverage, semgrep-tripwire) so they all agree on what a
// finding is. Shared constants live in scripts/lib.js, not here.

const crypto = require('node:crypto');
const fs = require('node:fs');
const { validateStandards } = require('./standards');
const {
  validateDesignFinding, designFingerprint, designVerdictOf,
  effectiveStatus, normalizeForFingerprint,
} = require('./design-findings');
const { validateCoverage, isPartial } = require('./coverage-ledger');
const {
  CONTROL_OR_BIDI, isPlainObject, isRepoRelativePath,
  validCalendarDate, expiryWithinHorizon, unknownKeyErrors,
  QUALIFIER_NEGATIONS, isPlaceholderText, PLACEHOLDER_FILLER,
  isSecretCitationPath,
  isPocEphemeralDir, isPocEphemeralArtifact,
  foldConfusables, parseJsonStrict,
  findDuplicateJsonKeys,
  cliGate,
} = require('./lib');

const SEVERITIES = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']);
const CONFIDENCES = new Set(['CONFIRMED', 'LIKELY', 'POSSIBLE']);
const VERDICTS = new Set(['confirmed', 'unclear', 'conditional', 'refuted', 'unchecked']);
// How far the evidence actually went: reading code, building/running a
// local harness, or observing the deployed system. A pass claim must
// name its level; source-only evidence never proves runtime behaviour.
const EVIDENCE_LEVELS = new Set(['source', 'build', 'runtime']);
// Invariant ids cited from SECURITY_MODEL.md (see docs/security-model.md).
const INVARIANT_ID = /^INV-[1-9]\d{0,8}$/; // capped: INV-<100k digits> is not an id
// Variant sweep (docs/variant-sweep-pr-drive.md): after a fix, the same
// root cause is hunted elsewhere by generalizing one axis at a time.
// variant_query records the reproducible git grep patterns of that
// sweep; variantOf/family link a variant to the original finding's
// fingerprint family (the original may already be fixed and absent
// from this document, so the link is a fingerprint, not a local id).
const FINGERPRINT_ID = /^loupe-[0-9a-f]{16}$/;
const VARIANT_AXES = new Set([
  'identifier', 'route', 'method', 'caller', 'entry-point',
  'auth-state', 'tenant', 'data-shape', 'sink', 'other',
]);
const VARIANT_OUTCOMES = new Set(['variants_found', 'none_found']);
// One sweep stays narrow enough to triage by hand; a wider hunt is
// split into further sweeps, each with its own variant_query.
const MAX_VARIANT_FILES = 40;
// Outcome vocabulary for a decided finding. These four are NOT synonyms:
// false-positive = the claim was never true (a control on the path kills
// it); accepted-risk = the claim is true and an owner accepts it until an
// expiry; mitigated = a compensating control reduces it (cite it);
// used-in-tests = the flagged pattern exists only in test code. Mixing
// them up is how real defects get buried as "false positives".
const OUTCOMES = new Set([
  'false-positive', 'accepted-risk', 'mitigated', 'used-in-tests',
]);
// Outcomes that reject the claim: verdict must be refuted.
const REJECTING_OUTCOMES = new Set(['false-positive', 'used-in-tests']);
const CWE_ID = /^CWE-[1-9]\d{0,4}$/;
// Tiered proof (docs/poc-fix-verification.md): a CRITICAL/HIGH confirmed
// finding carries a bounded proof-of-concept artifact or an explicit
// waiver that demotes confidence; MEDIUM/LOW confirmed carries an exact
// source->sink trace plus its precondition. A PoC never uses live
// credentials or real data, must reproduce on the pre-fix baseline, and
// emits a named marker so a later run can tell exploit from noise.
const POC_BEFORE = new Set(['reproduced', 'not-reproduced', 'not-run']);
const POC_AFTER = new Set(['blocked', 'still-reproduces', 'not-run']);
const TEST_PATH = /(?:^|\/)(?:tests?|__tests__|spec|fixtures?|e2e)(?:\/|$)|\.(?:test|spec)\./;
const ISO_DAY = /^\d{4}-\d{2}-\d{2}$/;
// Spec-to-code verdict (docs/mcp-agent-lifecycle-parity.md): one atomic
// requirement judged against the code. partial is usually the serious
// one (the happy path works, the guard does not); stronger-than-spec is
// undocumented behaviour, a finding only with a risk trace;
// undecidable names what evidence would decide it and can never carry
// a confirmed verdict.
const SPEC_VERDICTS = new Set([
  'implemented', 'partial', 'contradicted', 'absent',
  'stronger-than-spec', 'undecidable',
]);
const SPEC_VERDICT_FIELDS = new Set(['verdict', 'requirement', 'source']);
const MAX_GAPS = 1000;
const MAX_FINDINGS = 10000;
const MAX_STRING = 10000;
const MAX_FILE_BYTES = 10 * 1024 * 1024;
const ISO_DATE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;

function requireString(errors, finding, field, label, max = MAX_STRING) {
  const value = finding[field];
  if (typeof value !== 'string' || !value.trim()) {
    errors.push(label + ': ' + field + ' must be a non-empty string');
  } else if (value.length > max) {
    errors.push(label + ': ' + field + ' exceeds ' + max + ' characters');
  } else if (CONTROL_OR_BIDI.test(value)) {
    errors.push(label + ': ' + field + ' must not contain control or bidi characters');
  }
}

// Shared by findings.json and the PR-drive ledger (scripts/pr-ledger.js)
// so a variant means the same thing in both. ownFingerprint may be null
// when identity fields are too broken to fingerprint.
function validateVariantFields(record, label, ownFingerprint) {
  const errors = [];
  for (const field of ['variantOf', 'family']) {
    if (record[field] !== undefined &&
        (typeof record[field] !== 'string' || !FINGERPRINT_ID.test(record[field]))) {
      errors.push(label + ': ' + field + ' must be a loupe-<16 hex> ' +
        'fingerprint of the original finding');
    }
  }
  if (record.variantOf !== undefined && record.family === undefined) {
    errors.push(label + ': family is required with variantOf ' +
      '(the root fingerprint of the variant family)');
  }
  if (ownFingerprint && record.variantOf === ownFingerprint) {
    errors.push(label + ': variantOf must not be the finding itself');
  }
  if (ownFingerprint && record.variantOf !== undefined &&
      record.family === ownFingerprint) {
    errors.push(label + ': family must be the root original, not the variant itself');
  }
  if (ownFingerprint && record.variantOf === undefined &&
      record.family !== undefined && record.family !== ownFingerprint) {
    errors.push(label + ': family without variantOf must be the ' +
      'finding\'s own fingerprint (it is the family root)');
  }
  const query = record.variant_query;
  if (query !== undefined) {
    if (!isPlainObject(query)) {
      errors.push(label + ': variant_query must be an object with ' +
        'patterns, axes, filesScanned, and outcome');
    } else {
      errors.push(...unknownKeyErrors(query, new Set(
        ['patterns', 'axes', 'filesScanned', 'outcome']),
        label + '.variant_query'));
      if (!Array.isArray(query.patterns) || !query.patterns.length ||
          query.patterns.length > 20 ||
          query.patterns.some((pattern) => typeof pattern !== 'string' ||
            !pattern.trim() || pattern.length > 500 ||
            pattern.startsWith('-') || CONTROL_OR_BIDI.test(pattern)) ||
          new Set(query.patterns).size !== query.patterns.length) {
        errors.push(label + ': variant_query.patterns must be 1-20 unique ' +
          'git grep patterns (<=500 chars, never starting with "-" so a ' +
          'recorded pattern cannot become a grep option)');
      }
      if (!Array.isArray(query.axes) || !query.axes.length ||
          query.axes.length > VARIANT_AXES.size ||
          query.axes.some((axis) => !VARIANT_AXES.has(axis)) ||
          new Set(query.axes).size !== query.axes.length) {
        errors.push(label + ': variant_query.axes must be unique axes from ' +
          [...VARIANT_AXES].join(', ') +
          ' (generalize one axis at a time, record each axis tried)');
      }
      if (!Number.isInteger(query.filesScanned) || query.filesScanned < 1 ||
          query.filesScanned > MAX_VARIANT_FILES) {
        errors.push(label + ': variant_query.filesScanned must be an ' +
          'integer 1-' + MAX_VARIANT_FILES + ' (a sweep that scanned ' +
          'zero files is no sweep, whatever its outcome; one sweep ' +
          'stays narrow, split a wider hunt into further sweeps)');
      }
      if (!VARIANT_OUTCOMES.has(query.outcome)) {
        errors.push(label + ': variant_query.outcome must be one of ' +
          [...VARIANT_OUTCOMES].join(', '));
      }
    }
  }
  return errors;
}

// Shared negation/qualifier vocabulary lives in scripts/lib.js
// (QUALIFIER_NEGATIONS): baseline scopeCovers, security-model
// exclusionScope + isConfirmedText, and disposition suppression
// all consume the one set, so they cannot drift apart.
// SCOPE_NEGATIONS is the historical alias for the same set.
const SCOPE_NEGATIONS = QUALIFIER_NEGATIONS;

// Placeholder owners, structurally (see docs/security-model.md):
// any placeholder token anywhere in the owner is no owner.
const PLACEHOLDER_OWNER_TOKENS = new Set([
  'none', 'tbd', 'tba', 'tbc', 'pending', 'awaiting', 'unassigned',
  'unowned', 'nobody', 'no', 'not', 'never', 'null', 'undefined',
  'unknown', 'vacant', 'unclaimed', 'ownerless', 'nil', 'yet',
  'later', 'future', 'determined', 'decided', 'unresolved',
  'missing', 'empty', 'blank', 'anyone', 'someone', 'open',
  'placeholder', 'unconfirmed', 'provisional', 'dummy', 'example',
  'inactive', 'departed', 'former', 'confirmed',
  'anybody', 'somebody', 'everyone', 'everybody', 'whoever',
  'undecided', 'unallocated', 'anonymous', 'na', 'named',
  'appointed', 'left', 'resigned', 'ex',
  'noone', 'anon', 'whomever', 'any', 'chosen', 'selected',
  'unfilled', 'orphaned', 'gone', 'quit', 'retired', 'leave',
  'away', 'maybe', 'tentative', 'tentatively', 'probably',
  'formerly', 'terminated', 'previous', 'temporary', 'interim',
  // A role, a test fixture, or a person who is not here yet is
  // not an accountable owner: hiring / test user / demo user /
  // sample user / fake Alice / Alice (temp|test|demo|sample|
  // fake|unavailable|vacation) / next Alice / incoming Alice /
  // bot / system / admin are all no owner.
  'hiring', 'test', 'testing', 'demo', 'sample', 'fake', 'temp',
  'unavailable', 'vacation', 'next', 'incoming', 'bot', 'system',
  'admin', 'administrator', 'guest', 'default', 'generic',
  'shared', 'user', 'users', 'account', 'service', 'automated',
  'automation', 'script', 'root', 'superuser', 'webmaster',
  'postmaster', 'noreply', 'invalid', 'localhost',
  // A proposed/candidate owner, one still to confirm, or a
  // person no longer able to act (fired/deceased/suspended/
  // disabled/unreachable/revoked/locked/banned) is no owner:
  // "Alice (proposed)", "Alice candidate", "Alice to confirm".
  'proposed', 'candidate', 'nominee', 'suggested', 'confirm',
  'fired', 'deceased', 'suspended', 'disabled', 'unreachable',
  'revoked', 'locked', 'banned',
  // "Alice absent" / "Alice contract ended" is no owner either.
  'absent', 'ended',
  // A person in transition is not accountable either
  // (Alice acting / on sabbatical / in her notice period /
  // handover / unverified / transferred / reassigned /
  // rotating): these tokens reject wherever they sit.
  'acting', 'sabbatical', 'notice', 'handover', 'unverified',
  'transferred', 'reassigned', 'rotating', 'transfer',
  'reassign', 'handoff',
  // Absence / departure: Alice PTO, Alice OOO, Alice out of
  // office, Alice deactivated, Alice moved teams.
  'pto', 'ooo', 'deactivated', 'moved',
  // Absence/transition: Alice offline, Alice changed teams.
  // ("office" alone is not absence — "Alice (Office of the
  // CISO)" is a named owner; "out of office" rejects as a
  // phrase in validOwner.)
  'offline', 'changed',
  // Round 30 placeholder markers anywhere, like tbd: todo /
  // wip / xxx and the un-*/deferred family name work not
  // done, not a person ("Jane todo", "Jane wip" included);
  // numeric-suffixed stems (todo123, wip3, xxx123) reject
  // via PLACEHOLDER_NUMERIC_STEMS below.
  'todo', 'wip', 'xxx', 'xx', 'xxxx', 'unreviewed',
  'unchecked', 'skipped', 'skip', 'deferred', 'defer',
  'assumed', 'postponed', 'untested', 'awaited',
  'unvalidated', 'uninspected', 'unexamined', 'unaudited',
  'unassessed', 'unevaluated', 'unproven',
  // Round 31: Jane unendorsed/unattested is no owner.
  'unendorsed', 'unattested', 'unratified', 'unauthorized',
  'unauthorised',
  // Round 32: Jane unapproved/unpermitted/unconsented.
  'unapproved', 'unpermitted', 'unconsented',
  // Round 33: Jane unsanctioned/unblessed/unwarranted/
  // unwaived/unnamed/unidentified/redacted is no owner.
  'unsanctioned', 'unblessed', 'unwarranted', 'unwaived',
  'unnamed', 'unidentified', 'redacted',
  // Round 34: Jane unvetted/uncleared/withheld/
  // undisclosed/confidential is no owner either — a
  // person whose identity or clearance is withheld names
  // nobody accountable.
  'unvetted', 'uncleared', 'withheld', 'undisclosed',
  'confidential', // r38: replace me/add details/insert-name
  'replace', 'details', 'insert', 'fixme', 'blah', 'asdf',
  'lorem', 'ipsum', // blah/asdf/lorem ipsum: no owner
  // Round 39: a mock/fictitious/specimen owner is no owner.
  'mock', 'fictitious', 'specimen', 'illustrative',
  'exemplar',
  // Round 41: unspecified/whatever/idk/dunno and the
  // keyboard/common-password filler zxcv/letmein/
  // changeme name nobody accountable, wherever they sit.
  'unspecified', 'whatever', 'idk', 'dunno', 'zxcv',
  'letmein', 'changeme']);
// Bare role/team/org owners: an owner made ONLY of role
// words (Platform, InfoSec, SRE, Backend, Frontend, QA,
// DevOps, IT, Ops, Operations, Support, Helpdesk, Admins,
// Sysadmin, Owner, Maintainer, Reviewer, Approver, Lead,
// Tech Lead, Manager, Director, VP, CTO, CISO, CEO,
// Founder, Staff, Personnel, Department, Division, Group,
// Squad, Pod, Council, Board, Working Group, Task Force,
// Incident commander, Security team, AppSec team, Duty
// officer, Engineering, Management, Stakeholders, Team,
// Committee, On-call rotation) names nobody accountable.
// A NAMED person with an affiliation is a real owner
// ("Alice (Engineering)", "Alice - Security team lead"):
// role words beside a name are affiliation, not absence.
const ROLE_OWNER_TOKENS = new Set([
  'security', 'appsec', 'team', 'teams', 'rotation',
  'oncall', 'duty', 'officer', 'officers', 'engineering',
  'management', 'stakeholder', 'stakeholders', 'committee',
  'committees', 'platform', 'infosec', 'sre', 'backend',
  'frontend', 'qa', 'devops', 'it', 'ops', 'operations',
  'support', 'helpdesk', 'admins', 'sysadmin', 'sysadmins',
  'owner', 'owners', 'maintainer', 'maintainers',
  'reviewer', 'reviewers', 'approver', 'approvers', 'lead',
  'leads', 'tech', 'manager', 'managers', 'director',
  'directors', 'vp', 'cto', 'ciso', 'ceo', 'founder',
  'founders', 'staff', 'personnel', 'department',
  'departments', 'division', 'divisions', 'group', 'groups',
  'squad', 'squads', 'pod', 'pods', 'council', 'councils',
  'board', 'boards', 'working', 'task', 'force', 'incident',
  'commander', 'commanders',
  // Bare role/org words (round 28): Product, Design, Legal,
  // Compliance, Privacy, Trust and Safety, Customer/
  // Technical Support, NOC, SOC, Blue/Red Team, Release/
  // Product Manager, Staff/Principal/Software/Security
  // Engineer, Chief Architect, Architect, Consultant,
  // Contractor, Vendor, Partner, Agency, External,
  // Internal, Employee, Member. A named person beside them
  // is an affiliation and stays valid.
  'product', 'design', 'legal', 'compliance', 'privacy',
  'trust', 'safety', 'and', 'customer', 'technical', 'noc',
  'soc', 'blue', 'red', 'release', 'principal', 'software',
  'engineer', 'engineers', 'chief', 'architect',
  'architects', 'consultant', 'consultants', 'contractor',
  'contractors', 'vendor', 'vendors', 'partner', 'partners',
  'agency', 'agencies', 'external', 'internal', 'employee',
  'employees', 'member', 'members',
  // Bare role/org words (round 29): Infrastructure, Sales,
  // Marketing, Finance, HR, People, Data, Mobile, Web,
  // Cloud, Quality, Research, Growth, Risk, Audit,
  // Governance, Architecture, Enablement, Success (Customer
  // Success), Program Management, Project Manager, Senior/
  // Junior Engineer, Operator, Responder, App Owner, and
  // the org-context words that launder a team into a person
  // (Product Team (Acme), Blue Team at Acme,
  // @org/security-team, Office of the CISO bare).
  'infrastructure', 'sales', 'marketing', 'finance', 'hr',
  'people', 'data', 'mobile', 'web', 'cloud', 'quality',
  'research', 'growth', 'risk', 'audit', 'governance',
  'architecture', 'enablement', 'success', 'program',
  'project', 'senior', 'junior', 'operator', 'operators',
  'responder', 'responders', 'app', 'org', 'office', 'of',
  'the', 'at',
  // Round 30 role/team/org words: sec/dev/eng/payments
  // team abbreviations (sec-team, app-sec, dev-team,
  // eng-team, Payments Team), role titles alone (Chief
  // Information Security Officer, Vice President, General
  // Manager), and org/company words (Acme, Acme Corp/Inc/
  // LLC/Ltd/GmbH, Acme security team, @acme/security-team,
  // sec@acme.com, payments-team@company.com). A named
  // person beside them is an affiliation and stays valid
  // (Alice (Blue Team), Bob Sales, Henry Cloud: role-word
  // surnames beside a first name are names).
  'sec', 'dev', 'eng', 'payments', 'payment',
  'information', 'vice', 'president', 'presidents',
  'general', 'executive', 'executives', 'acme', 'corp',
  'corporation', 'inc', 'llc', 'ltd', 'limited', 'gmbh',
  'company', 'com', 'co', 'plc', 'holdings', 'labs',
  'systems', 'solutions', 'technologies', 'global',
  'international', 'industries', 'enterprises',
  'ventures', 'capital', 'uk', 'us', 'usa', 'eu', 'emea',
  'apac',
  // Round 31 collective/org/title/mailbox words: Payments
  // Crew/Guild/Chapter/Tribe/Unit/Function, Security
  // Guild/Collective, AppSec Guild, Engineering Chapter;
  // company suffixes (Foobar Technologies/Systems/
  // Solutions/Labs/Holdings/Group/Partners/Associates/
  // Consulting/Software/Security/LLP/SAS/NV/AB/Oy/SDN BHD/
  // DMCC); titles (Chief Technology/Operating/Financial/
  // Revenue Officer, Head of Security/Engineering,
  // Managing Director, General/Chief Counsel, Data
  // Protection Officer, Scrum Master, Agile Coach, Shift
  // Lead); role mailboxes (secops@/devsecops@/csirt@/
  // abuse@/hostmaster@, @acme/secops). A named person
  // beside them in a separated segment stays valid
  // (Payments Team (Alice Chen), Blue Team (Alice),
  // Payments Team, Alice Chen); a single name token glued
  // to the collective/org in one segment (Alice Team,
  // Team Alice, alice-team, Corp Alice, Alice Acme) is
  // name-token laundering and rejects, while role-word
  // surnames (Bob Sales, Alice Co/Eu/Us/Uk/It/Hr) stay
  // names.
  'crew', 'guild', 'chapter', 'tribe', 'unit', 'function',
  'collective', 'associates', 'consulting', 'llp', 'sas',
  'nv', 'ab', 'oy', 'sdn', 'bhd', 'dmcc', 'technology',
  'operating', 'financial', 'revenue', 'head', 'managing',
  'counsel', 'protection', 'scrum', 'master', 'agile',
  'coach', 'shift', 'secops', 'devsecops', 'csirt',
  'abuse', 'hostmaster',
  // Round 32 collectives (Payments Alliance/Coalition/
  // Consortium/Federation/Network/Community/Forum/Clan/
  // Circle/Cohort), company suffixes (Foobar Kft/KK/GK),
  // titles (Chief Strategy Officer, Head of Innovation/
  // Delivery, Delivery/Change Manager), and role
  // mailboxes (cert@/psirt@/disclosure@/vuln@/
  // securityteam@/purple-team@). A separated named person
  // stays valid; glued single-name forms (Alice Security,
  // Bob Team) are laundering and reject, like Alice Team.
  'alliance', 'coalition', 'consortium', 'federation',
  'network', 'community', 'forum', 'clan', 'circle',
  'cohort', 'kft', 'kk', 'gk', 'strategy', 'innovation',
  'delivery', 'change', 'cert', 'psirt', 'disclosure',
  'vuln', 'securityteam', 'purple',
  // Round 33 collectives (Payments Syndicate/Association/
  // Society/Union/League/Assembly/Panel/Commission/
  // Bureau/Authority/Institute/Foundation), titles
  // (Chairman, Problem Manager, Enterprise Architect,
  // Head of AI), and role mailboxes (info@/contact@/
  // hello@/all@/list@/blueteam@/redteam@/threat-intel@/
  // triage@/escalation@). A separated named person stays
  // valid; role-word surnames beside a name stay names.
  'syndicate', 'association', 'society', 'union',
  'league', 'assembly', 'panel', 'commission', 'bureau',
  'authority', 'institute', 'foundation', 'chairman',
  'chairwoman', 'chairperson', 'problem', 'enterprise',
  'ai', 'info', 'contact', 'hello', 'all', 'list',
  'blueteam', 'redteam', 'threat', 'intel', 'triage',
  'escalation',
  // Round 34 collectives (Payments Directorate/Desk/
  // Hotline/Taskforce) and the help@ role mailbox. A
  // separated named person stays valid, and a role-word
  // surname beside a name stays a name (Bob Council).
  'directorate', 'directorates', 'desk', 'desks',
  'hotline', 'hotlines', 'taskforce', 'taskforces',
  'help',
  // Round 43 bare role owners: a control/third-party
  // owner, leadership, GRC, fullstack, deployment, and
  // the watcher family (auditor/assessor/observer/
  // watcher/monitor/guardian/custodian/steward/
  // champion/sponsor and kin) or a bare accountability
  // adjective (accountable/responsible/designated/
  // nominated/assigned/tasked/entrusted) names nobody
  // accountable, alone or combined with other role/
  // filler words. A named person beside them stays
  // valid (Alice Chen, Alice Auditor).
  'control', 'controls', 'third', 'party', 'parties',
  'leadership', 'grc', 'fullstack', 'stack',
  'deployment', 'deployments', 'auditor', 'auditors',
  'assessor', 'assessors', 'observer', 'observers',
  'watcher', 'watchers', 'monitor', 'monitors',
  'guardian', 'guardians', 'custodian', 'custodians',
  'steward', 'stewards', 'champion', 'champions',
  'sponsor', 'sponsors', 'accountable', 'responsible',
  'designated', 'nominated', 'assigned', 'tasked',
  'entrusted', 'examiner', 'examiners', 'inspector',
  'inspectors', 'evaluator', 'evaluators', 'overseer',
  'overseers', 'supervisor', 'supervisors',
  'coordinator', 'coordinators', 'facilitator',
  'facilitators', 'liaison', 'liaisons', 'delegate',
  'delegates', 'representative', 'representatives',
  'spokesperson', 'advocate', 'advocates',
  'evangelist', 'evangelists', 'patron', 'patrons',
  'trustee', 'trustees', 'fiduciary', 'caretaker',
  'caretakers', 'keeper', 'keepers', 'warden',
  'wardens', 'sentinel', 'sentinels', 'lookout',
  'lookouts',
  // Round 44 officer titles: ethics/integrity
  // officer and chief experience/digital/artificial
  // intelligence officer name a role, not a person,
  // like chief information security officer.
  'ethics', 'integrity', 'experience', 'digital',
  'artificial', 'intelligence',
]);
// Placeholder stems that also reject with a numeric suffix
// (tbd123, pending2): listed in docs/security-model.md.
const PLACEHOLDER_NUMERIC_STEMS = [
  'tbd', 'tba', 'tbc', 'pending', 'placeholder', 'dummy',
  'example', 'unconfirmed', 'provisional', 'unknown', 'nobody',
  'former', 'none', 'todo', 'wip', 'xxx', 'xx',
  'unreviewed', 'unchecked', 'skipped', 'deferred',
  'assumed', 'postponed', 'untested', 'awaited',
  'unvalidated',
  // Round 31 numeric stems: uninspected2/unexamined2/
  // unaudited2/unassessed2/unevaluated2/unproven2/xxxx2.
  'uninspected', 'unexamined', 'unaudited', 'unassessed',
  'unevaluated', 'unproven', 'xxxx', 'unendorsed',
  'unattested', 'unratified',
  // Round 32 numeric stems: unauthorised2/unauthorized2
  // and the unapproved/unpermitted/unconsented kin.
  'unauthorised', 'unauthorized', 'unapproved',
  'unpermitted', 'unconsented',
  // Round 33 numeric stems: the unsanctioned kin.
  'unsanctioned', 'unblessed', 'unwarranted', 'unwaived',
  'unnamed', 'unidentified', 'redacted',
  // Round 34 numeric stems: the unvetted kin.
  'unvetted', 'uncleared', 'withheld', 'undisclosed',
  'confidential', 'fixme',
  // Round 40 numeric stems: demo123/mock123/sample123/
  // fake123/test123 and filler-name stems name nobody.
  'demo', 'mock', 'sample', 'fake', 'test', 'foo',
  'bar', 'abc', 'xyz',
  // Round 41 numeric stems: admin123/root123/user123/
  // team123/default123/temp123 and kin name a fixture,
  // not a person.
  'unspecified', 'whatever', 'idk', 'dunno', 'someone',
  'anyone', 'team', 'admin', 'root', 'user', 'zxcv',
  'letmein', 'changeme', 'default', 'temp', 'temporary',
];

// Round 42 owner filler: a person/role label (person,
// human, point of contact, poc, developer, superadmin), a
// field label (username/login/handle/email/value/input/
// text/string/title/label/id/key/token/secret/password,
// first/last), or a deferral/state word (available/
// waiting/eventually/someday/planned/scheduled/queued/
// backlog/in progress/under review) names nobody when it
// is ALL the owner is, alone or combined with the shared
// placeholder filler vocabulary. A named person beside
// such a word (Alice Chen, Alice Developer) stays valid.
const OWNER_FILLER_TOKENS = new Set([
  'person', 'human', 'point', 'contact', 'poc',
  'developer', 'developers', 'superadmin', 'super',
  'username', 'login', 'handle', 'email', 'value',
  'input', 'text', 'string', 'title', 'label', 'id',
  'key', 'token', 'secret', 'password', 'passwd', 'first',
  'last', 'standard', 'misc', 'other', 'etc', 'void',
  'visitor', 'public', 'some', 'available', 'waiting',
  'eventually', 'someday', 'planned', 'scheduled',
  'queued', 'backlog', 'progress', 'review', 'under',
  'in', 'a', 'an', 'the', 'of', 'for', 'filler', 'name',
  'owner', 'assignee', 'employee', 'staff', 'member',
  'qwerty', 'asdf', 'zxcv',
]);
// Canonical placeholder people, single-token form: a bare
// John/Jane/Doe/Alice/Bob (and the crypto-example kin)
// names nobody accountable; the same name with a surname
// (Alice Chen, John Smith) is a person. John/Jane Doe in
// either order already rejects above.
const PLACEHOLDER_FIRST_NAMES = new Set([
  'john', 'jane', 'doe', 'alice', 'bob', 'carol', 'dave',
  'eve', 'frank', 'grace', 'heidi', 'ivan', 'judy',
  'mallory', 'oscar', 'peggy', 'rupert', 'sybil', 'ted',
  'victor', 'walter', 'wendy', 'charlie', 'dan', 'erin',
]);
function ownerTokens(owner) {
  // Confusable folding: a placeholder owner spelled with a
  // Cyrillic/Greek lookalike, fullwidth letters, or accents
  // ("t\u0432d", fullwidth tbd, "Alice p\u0435nding") is the
  // placeholder it reads as; a real Unicode name still folds
  // to a name and stays valid.
  return foldConfusables(owner).toLowerCase()
    .split(/[^\p{L}\p{N}]+/u).filter(Boolean);
}

function validOwner(owner) {
  if (typeof owner !== 'string' || !owner.trim()) return false;
  // "Alice?" is a question, not an owner; an address at a
  // test/example/invalid domain (alice@test.com) names nobody
  // accountable either (its tokens also trip the set below).
  if (owner.includes('?')) return false;
  if (/[@.]\s*(?:test|example|invalid|localhost|local)\b/i.test(owner)) {
    return false;
  }
  if (/\bn\s*[./]\s*a\b/i.test(owner)) return false;
  if (/\bt\s*\.\s*b\s*\.\s*[dtc]\b/i.test(owner)) return false;
  const tokens = ownerTokens(owner);
  if (!tokens.length) return false;
  // Template owners (your name, name here, add/enter/fill/
  // write/insert/replace name|owner, bare name) name
  // nobody, wherever the template sits.
  if (tokens.length === 1 && tokens[0] === 'name') {
    return false;
  }
  if (tokens.some((token, at) =>
      (['your', 'add', 'enter', 'fill', 'write', 'insert',
        'replace', 'change', 'edit', 'update', 'provide',
        'type', 'put'].includes(token) &&
       ['name', 'owner'].includes(tokens[at + 1])) ||
      (['name', 'owner'].includes(token) &&
       tokens[at + 1] === 'here'))) {
    return false;
  }
  // Round 40 template owners: a filler name alone or
  // listed (foo, bar, abc, xyz, foo bar), a name-field
  // label (first/last/full/given/family name, firstname
  // lastname, bare firstname/lastname/fullname), and the
  // canonical placeholder person (John/Jane Doe, either
  // order) name nobody accountable. A real surname beside
  // a real first name (John Smith, Alice Bar) stays a name.
  if (tokens.every((token) =>
      ['foo', 'bar', 'baz', 'foobar', 'abc', 'xyz', 'qux']
        .includes(token))) {
    return false;
  }
  // Round 41/42: an owner made ONLY of filler words
  // (soon, because, stuff, test user, person, point of
  // contact, username, first last, in progress, under
  // review) names nobody; a named person beside such a
  // word (Alice Legacy, Alice Chen) is a name and stays
  // valid.
  if (tokens.every((token) =>
      PLACEHOLDER_FILLER.has(token) ||
      OWNER_FILLER_TOKENS.has(token) ||
      // Role words count toward all-filler (control
      // owner, third party), except a bare two-letter
      // handle (ab, jd) which is a resolvable owner.
      (ROLE_OWNER_TOKENS.has(token) &&
        (tokens.length > 1 || token.length >= 3)))) {
    return false;
  }
  // Keyboard mash, a repeated-character token, or an
  // alphabet/keyboard sequence (aaaa, abcd, qwerty)
  // names nobody. A bare placeholder first name (alice)
  // stays a resolvable owner here; the stricter
  // disposition gate in baseline.js rejects it as an
  // accepted-risk outcomeOwner (round 42).
  if (tokens.length === 1 &&
      (
       /^(.)\1{2,}$/.test(tokens[0]) ||
       'abcdefghijklmnopqrstuvwxyz'.includes(tokens[0]) &&
         tokens[0].length >= 4 ||
       /^(?:qwerty|asdf|zxcv|qwertz|azerty)/.test(tokens[0]))) {
    return false;
  }
  if (tokens.some((token, at) =>
      (['first', 'last', 'full', 'given', 'family', 'sur']
        .includes(token) && tokens[at + 1] === 'name') ||
      ['firstname', 'lastname', 'fullname'].includes(token))) {
    return false;
  }
  if ((tokens.includes('john') || tokens.includes('jane')) &&
      tokens.includes('doe')) {
    return false;
  }
  // A bare one-character owner (x, a, j, ß) names nobody
  // accountable; initials of two or more characters (jd,
  // ab) and an initial beside a name (J Chen) are a handle
  // a reviewer can resolve, and a single CJK character is
  // a full surname character. Split single characters
  // (a b, x y, 1 2) and bare numbers name nobody either.
  if (tokens.length === 1 && tokens[0].length === 1 &&
      !/[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Hangul}]/u
        .test(tokens[0])) {
    return false;
  }
  if (tokens.length > 1 &&
      tokens.every((token) => /^[a-z0-9]$/.test(token))) {
    return false;
  }
  if (tokens.every((token) => /^\d+$/.test(token))) {
    return false;
  }
  // Bare lowercase initials (ab, like jd) are a handle;
  // the uppercase company form (Foobar AB, Payments Team
  // AB) is a legal suffix and rejects below.
  if (owner.trim() === 'ab') return true;
  // A company legal suffix as the core tail is a company,
  // not a person (Foobar Corp, Acme Inc/LLC/Ltd/GmbH),
  // however name-like the word before it; a named person
  // with a parenthesized company (Alice (Acme Inc)) keeps
  // the person as the core and stays valid.
  const coreForSuffix = ownerTokens(owner.split('(')[0]);
  // Dotted company suffixes tokenize apart: Foobar
  // d.o.o. / Foobar Sp. z o.o. are companies, not people.
  const suffixTail = coreForSuffix.slice(-4).join(' ');
  if (coreForSuffix.length >= 3 &&
      (/(^| )d o o$/.test(suffixTail) ||
       /(^| )sp z o o$/.test(suffixTail) ||
       /(^| )z o o$/.test(suffixTail) ||
       /(^| )e v$/.test(suffixTail) ||
       /(^| )e g$/.test(suffixTail))) {
    return false;
  }
  // Round 33-34 company suffixes in their legal spelling
  // (Foobar SARL/SpA/AS/ApS/LP/PC/KG/SE/SRO/JSC/PLLC/
  // BVBA/UG/KGaA/eG): case carries the suffix, so a
  // lowercase surname (Alice As/Se/Ug) stays a name while
  // the legal form is a company.
  if (coreForSuffix.length >= 2 &&
      /\s(?:SARL|SpA|AS|ApS|LP|PC|KG|SE|SRO|JSC|PLLC|BVBA|UG|KGaA|eG)\.?\s*$/
        .test(owner.split('(')[0].trim())) {
    return false;
  }
  if (coreForSuffix.length >= 2 &&
      ['corp', 'corporation', 'inc', 'llc', 'ltd',
       'limited', 'gmbh', 'company', 'plc', 'sa', 'ag',
       'bv', 'pty', 'srl', 'technologies', 'systems',
       'solutions', 'labs', 'holdings', 'group', 'partners',
       'associates', 'consulting', 'software', 'security',
       'llp', 'sas', 'nv', 'ab', 'oy', 'dmcc', 'bhd',
       'kft', 'kk', 'gk', 'sarl', 'spa', 'aps', 'kg',
       'sro', 'jsc', 'pllc', 'bvba', 'kgaa',
       'acme'].includes(
        coreForSuffix[coreForSuffix.length - 1])) {
    return false;
  }
  // Any team owner needs a named person somewhere in it:
  // Payments Team, Acme Security Team, sec-team and
  // @acme/payments-team name a mailbox/rotation, while
  // Alice (Blue Team) and Alice - Security team lead name
  // Alice. A named token is a letter token that is neither
  // a role/org word nor a placeholder.
  const namedTokens = (list) => list.filter((token) =>
    /\p{L}/u.test(token) && token.length >= 2 &&
    !ROLE_OWNER_TOKENS.has(token) &&
    !PLACEHOLDER_OWNER_TOKENS.has(token) &&
    token !== 'on' && token !== 'call');
  const COLLECTIVES = ['team', 'teams', 'crew', 'guild',
    'chapter', 'tribe', 'unit', 'function', 'collective',
    'squad', 'squads', 'pod', 'pods', 'committee',
    'committees', 'department', 'departments', 'division',
    'alliance', 'coalition', 'consortium',
    'federation', 'network', 'community', 'forum', 'clan',
    'circle', 'cohort',
    // Round 33 collectives, same judgement.
    'syndicate', 'association', 'society', 'union',
    'league', 'assembly', 'panel', 'commission', 'bureau',
    'authority', 'institute', 'foundation',
    // Round 34 collectives, same judgement.
    'directorate', 'directorates', 'desk', 'desks',
    'hotline', 'hotlines', 'taskforce', 'taskforces'];
  // Role shape (round 44): a two-token "<noun> owner"
  // or "<noun> officer" segment names a role whatever
  // the noun (banana owner, widget owner, ethics
  // officer), not only the listed role nouns. A
  // separated named person beside it (product owner
  // (Alice Chen), Alice Chen, product owner) is the
  // accountable owner and stays valid.
  {
    const segments = owner.split(/[(),;]|\s[-\u2013\u2014]\s/)
      .map((segment) => ownerTokens(segment))
      .filter((segment) => segment.length);
    const tailAt = segments.findIndex((segment) =>
      segment.length === 2 &&
      ['owner', 'owners', 'officer', 'officers']
        .includes(segment[1]));
    if (tailAt !== -1 &&
        !segments.some((segment, at) => at !== tailAt &&
          namedTokens(segment).length)) {
      return false;
    }
  }
  if (tokens.some((token) => COLLECTIVES.includes(token))) {
    if (!namedTokens(tokens).length) return false;
  }
  // Name-token laundering: one name token glued to a
  // collective/org phrase in a single segment (Alice
  // Payments Team, Team Alice, Alice Team, alice-team,
  // team-alice, Corp Alice, Alice Acme) is a team/org
  // wearing a first name. A structurally separated named
  // person is accountable (Payments Team (Alice Chen),
  // Blue Team (Alice), Payments Team, Alice Chen, Alice
  // Chen (Blue Team), Alice - Security team lead), and a
  // full name in the segment is a person with an
  // affiliation. Role-word surnames are not collectives/
  // orgs here (Bob Sales, Alice Co/Eu/Us/Uk/It/Hr pass).
  const ORG_WORDS = ['corp', 'corporation', 'acme', 'inc',
    'llc', 'ltd', 'limited', 'gmbh', 'company', 'plc',
    'holdings', 'labs', 'systems', 'solutions',
    'technologies', 'group', 'partners', 'associates',
    'consulting', 'software', 'security', 'llp', 'sas',
    'nv', 'ab', 'oy', 'sdn', 'bhd', 'dmcc', 'kft', 'kk',
    'gk', 'sarl', 'spa', 'aps', 'kg', 'sro', 'jsc',
    'pllc', 'bvba', 'kgaa', 'global',
    'international', 'industries', 'enterprises',
    'ventures', 'capital'];
  if (!/^\S+@\S+$/.test(owner.trim())) {
    const segments = owner.split(/[(),;]|\s[-\u2013\u2014]\s/);
    for (const segment of segments) {
      const segTokens = ownerTokens(segment);
      if (namedTokens(segTokens).length === 1 &&
          segTokens.some((token) =>
            COLLECTIVES.includes(token) ||
            ORG_WORDS.includes(token))) {
        return false;
      }
    }
  }
  // Bare role/team/org: every token is a role word, so no
  // person is named. A name beside role words is a named
  // owner with an affiliation and stays valid.
  if (tokens.every((token) => ROLE_OWNER_TOKENS.has(token))) {
    return false;
  }
  // Laundering: a role/team token plus an org/domain does
  // not make a person. An email/handle local part made only
  // of role words (oncall@, legal@, blue-team@) names a
  // mailbox, not an owner (alice@company.com is a person);
  // a role core with a parenthesized org (Product Team
  // (Acme)) or an "at <org>" tail (Blue Team at Acme) is
  // still a team. A name before the parenthesis/at is a
  // named owner with an affiliation (Alice (Blue Team),
  // Alice (Office of the CISO)).
  const emailLocal = /^([^\s@]+)@/.exec(owner.trim());
  if (emailLocal) {
    const localTokens = ownerTokens(emailLocal[1]);
    if (localTokens.length && localTokens.every((token) =>
      ROLE_OWNER_TOKENS.has(token) ||
      PLACEHOLDER_OWNER_TOKENS.has(token))) {
      return false;
    }
  }
  const core = owner.split('(')[0];
  const coreTokens = ownerTokens(core);
  if (coreTokens.length && coreTokens.every((token) =>
    ROLE_OWNER_TOKENS.has(token)) &&
      owner.includes('(')) {
    // A role core with a parenthesized NAMED person is
    // that person (Payments Team (Alice Chen), Blue Team
    // (Alice)); a parenthesized org (Product Team (Acme))
    // is still a team.
    const paren = owner.slice(owner.indexOf('(') + 1,
      owner.lastIndexOf(')') === -1
        ? undefined : owner.lastIndexOf(')'));
    if (!namedTokens(ownerTokens(paren)).length) {
      return false;
    }
  }
  const atIndex = tokens.indexOf('at');
  if (atIndex > 0 && tokens.slice(0, atIndex).every((token) =>
    ROLE_OWNER_TOKENS.has(token))) {
    return false;
  }
  // "Alice out of office" is absence, not an owner.
  if (tokens.some((token, at) => token === 'out' &&
      tokens[at + 1] === 'of' && tokens[at + 2] === 'office')) {
    return false;
  }
  // "On-call" tokenizes to on+call: a bare rotation names
  // nobody, but a named person with an on-call affiliation
  // ("Alice Smith (on-call)") is a real owner.
  if (tokens.some((token, at) =>
        token === 'on' && tokens[at + 1] === 'call') &&
      !tokens.some((token) => token !== 'on' &&
        token !== 'call' && !ROLE_OWNER_TOKENS.has(token) &&
        !PLACEHOLDER_OWNER_TOKENS.has(token))) {
    return false;
  }
  return !tokens.some((token) =>
    PLACEHOLDER_OWNER_TOKENS.has(token) ||
    token.startsWith('assign') ||
    PLACEHOLDER_NUMERIC_STEMS.some((stem) =>
      token.startsWith(stem) &&
      /^\d+$/.test(token.slice(stem.length))));
}

// Outcome + control citation + scanner evidence (docs/scanner-leads-fp-loop.md).
// A false-positive justification must name the control that kills the
// claim at file:line — "the framework handles it" without a location is
// a rationalization, not a refutation. Scanner leads attach as
// scannerEvidence only after a Loupe source->sink trace confirms (or
// refutes) them: an untriaged lead is never a finding, and scanner
// output alone never upgrades a verdict.
function validateOutcomeFields(finding, label, verdict, options = {}) {
  const errors = [];
  if (finding.outcome !== undefined && !OUTCOMES.has(finding.outcome)) {
    errors.push(label + ': outcome must be one of ' + [...OUTCOMES].join(', ') +
      ' (false-positive is not accepted-risk is not mitigated is not used-in-tests)');
  }
  if (finding.outcome !== undefined || finding.outcomeReason !== undefined) {
    requireString(errors, finding, 'outcomeReason', label);
    // A placeholder reason ("TODO", "tbd") is no reason: the
    // disposition suppresses nothing until a real, checkable
    // reason is recorded (shared isPlaceholderText, lib.js).
    if (typeof finding.outcomeReason === 'string' &&
        finding.outcomeReason.trim() &&
        isPlaceholderText(finding.outcomeReason)) {
      errors.push(label + ': outcomeReason is a placeholder ' +
        '(value redacted); a disposition needs ' +
        'a real reason a reviewer can check — a placeholder ' +
        'reason suppresses nothing');
    }
  }
  if (REJECTING_OUTCOMES.has(finding.outcome) && verdict !== 'refuted') {
    errors.push(label + ': outcome "' + finding.outcome +
      '" rejects the claim, so verdict must be "refuted" with verdictReason');
  }
  if (finding.outcome === 'mitigated' &&
      !['refuted', 'conditional'].includes(verdict)) {
    errors.push(label + ': outcome "mitigated" requires verdict "refuted" ' +
      '(control fully kills it) or "conditional" (partial mitigation, ' +
      'state the remaining condition)');
  }
  if (finding.outcome === 'accepted-risk' && verdict === 'refuted') {
    errors.push(label + ': outcome "accepted-risk" means the claim is true; ' +
      'it cannot be verdict "refuted" (that is how real defects get buried)');
  }
  if (finding.outcome === 'accepted-risk' &&
      !['confirmed', 'conditional'].includes(verdict)) {
    errors.push(label + ': outcome "accepted-risk" requires a traced ' +
      'verdict ("confirmed" or "conditional"); an unchecked claim cannot ' +
      'be accepted, only ignored');
  }
  // Accepted risk needs a named owner, placeholder-checked with
  // the same structural rule as SECURITY_MODEL.md owners: an
  // ownerless acceptance is suppression with nobody accountable.
  if (finding.outcome === 'accepted-risk' &&
      !validOwner(finding.outcomeOwner)) {
    errors.push(label + ': outcome "accepted-risk" requires ' +
      'outcomeOwner naming a real owner (placeholder owners ' +
      'like "tbd"/"nobody"/"alice (tentative)" are no owner)');
  } else if (finding.outcomeOwner !== undefined &&
      (finding.outcome !== 'accepted-risk' ||
       typeof finding.outcomeOwner !== 'string' ||
       finding.outcomeOwner.length > 200 ||
       CONTROL_OR_BIDI.test(finding.outcomeOwner))) {
    errors.push(label + ': outcomeOwner is only for outcome ' +
      '"accepted-risk" and must be a string <=200 chars');
  }
  // Expiry: an accepted risk and a recorded false positive both go stale.
  // The baseline re-raises a rejected finding past its expiry or when the
  // cited control code changes, so the date is mandatory, not decoration.
  if (['accepted-risk', 'false-positive', 'used-in-tests', 'mitigated']
    .includes(finding.outcome) || finding.outcomeExpiresAt !== undefined) {
    if (typeof finding.outcomeExpiresAt !== 'string' ||
        !ISO_DAY.test(finding.outcomeExpiresAt) ||
        !validCalendarDate(finding.outcomeExpiresAt)) {
      errors.push(label + ': outcomeExpiresAt must be a YYYY-MM-DD date ' +
        '(accepted risks and recorded rejections expire; they never ' +
        'suppress forever)');
    } else if (!expiryWithinHorizon(finding.outcomeExpiresAt,
        options.now || new Date())) {
      errors.push(label + ': outcomeExpiresAt is more than 2 years out; ' +
        'an expiry that far away suppresses without a review date');
    }
  }
  if (finding.outcomeScope !== undefined &&
      (typeof finding.outcomeScope !== 'string' ||
       !finding.outcomeScope.trim() || finding.outcomeScope.length > 500 ||
       CONTROL_OR_BIDI.test(finding.outcomeScope))) {
    errors.push(label + ': outcomeScope must be a non-empty string <=500 chars ' +
      '(the path/surface the outcome covers; default is the finding file)');
  }
  const controlRequired = ['false-positive', 'mitigated', 'used-in-tests']
    .includes(finding.outcome);
  if (controlRequired || finding.control !== undefined) {
    const control = finding.control;
    if (!isPlainObject(control)) {
      errors.push(label + ': control must be an object {file, lineStart} ' +
        'naming the control that justifies the outcome, at file:line');
    } else {
      errors.push(...unknownKeyErrors(control, new Set(
        ['file', 'lineStart', 'lineEnd', 'name']), label + '.control'));
      if (!isRepoRelativePath(control.file) ||
          /^(?:\.loupe|\.git)\//.test(control.file) ||
          isSecretCitationPath(control.file)) {
        errors.push(label + ': control.file must be a canonical ' +
          'repository-relative source path (never .loupe/, .git/, ' +
          'or a secret/private path like .env, credentials.json, ' +
          'src/id_rsa, .aws/credentials: a private or metadata ' +
          'file is not a control, and its path must not ride ' +
          'into SARIF/baseline exports)');
      }
      if (finding.outcome === 'used-in-tests' &&
          isRepoRelativePath(control.file) &&
          !/(?:^|\/)(?:tests?|__tests__|spec|fixtures?|e2e)(?:\/|$)|\.(?:test|spec)\./
            .test(control.file)) {
        errors.push(label + ': outcome "used-in-tests" must cite a test ' +
          'location as control (test/spec/fixture path), not production code');
      }
      if (!Number.isInteger(control.lineStart) || control.lineStart < 1 ||
          control.lineStart > 10000000) {
        errors.push(label + ': control.lineStart must be a positive integer');
      }
      if (control.lineEnd !== undefined &&
          (!Number.isInteger(control.lineEnd) ||
           control.lineEnd < control.lineStart ||
           control.lineEnd > 10000000 ||
           control.lineEnd - control.lineStart > 200)) {
        errors.push(label + ': control.lineEnd must be an integer >= lineStart ' +
          'spanning at most 200 lines (the baseline hashes exactly these ' +
          'lines to detect control changes)');
      }
      if (control.name !== undefined &&
          (typeof control.name !== 'string' || !control.name.trim() ||
           control.name.length > 200 || CONTROL_OR_BIDI.test(control.name))) {
        errors.push(label + ': control.name must be a non-empty string <=200 chars');
      }
    }
  }
  if (finding.scannerEvidence !== undefined) {
    if (!Array.isArray(finding.scannerEvidence) ||
        !finding.scannerEvidence.length ||
        finding.scannerEvidence.length > 20) {
      errors.push(label + ': scannerEvidence must be an array of 1-20 leads ' +
        'that a Loupe trace confirmed or refuted');
    } else {
      if (!['confirmed', 'conditional', 'refuted'].includes(verdict)) {
        errors.push(label + ': scannerEvidence attaches only after a Loupe ' +
          'trace confirms, conditions, or refutes the lead (verdict is "' +
          verdict + '"); an untriaged scanner lead is not a finding');
      }
      const seen = new Set();
      finding.scannerEvidence.forEach((lead, leadIndex) => {
        const leadLabel = label + '.scannerEvidence[' + leadIndex + ']';
        if (!isPlainObject(lead)) {
          errors.push(leadLabel + ' must be an object {tool, ruleId, file, lineStart}');
          return;
        }
        errors.push(...unknownKeyErrors(lead, new Set(
          ['tool', 'ruleId', 'cwe', 'file', 'lineStart', 'leadId']),
          leadLabel));
        for (const field of ['tool', 'ruleId']) {
          if (typeof lead[field] !== 'string' || !lead[field].trim() ||
              lead[field].length > 200 || CONTROL_OR_BIDI.test(lead[field])) {
            errors.push(leadLabel + ': ' + field +
              ' must be a non-empty string <=200 chars');
          }
        }
        if (lead.cwe !== undefined &&
            (typeof lead.cwe !== 'string' || !CWE_ID.test(lead.cwe))) {
          errors.push(leadLabel + ': cwe must be a CWE-<n> id when present');
        }
        if (!isRepoRelativePath(lead.file)) {
          errors.push(leadLabel + ': file must be a canonical ' +
            'repository-relative path');
        } else if (lead.file !== finding.file) {
          errors.push(leadLabel + ': file must match the finding file ' +
            '(a lead about another file is a different finding)');
        }
        if (!Number.isInteger(lead.lineStart) || lead.lineStart < 1 ||
            lead.lineStart > 10000000) {
          errors.push(leadLabel + ': lineStart must be a positive integer');
        }
        if (lead.leadId !== undefined &&
            (typeof lead.leadId !== 'string' ||
             !/^lead-[0-9a-f]{16}$/.test(lead.leadId))) {
          errors.push(leadLabel + ': leadId must be a lead-<16 hex> id from ' +
            'scripts/scanner-leads.js when present');
        }
        const key = [lead.tool, lead.ruleId, lead.file, lead.lineStart].join('|');
        if (seen.has(key)) errors.push(leadLabel + ': duplicate scanner lead');
        seen.add(key);
      });
    }
  }
  return errors;
}

// One fix-verification record, embedded on a finding (fix attempt in
// progress) or top-level in doc.fixVerifications (closure evidence for
// a baselined finding, keyed by fingerprint). Anti-gaming: "blocked
// after" is meaningless unless the same PoC reproduced before — a PoC
// that never exploited proves nothing when it stops. Scanner-green is
// not a field here on purpose: it is not evidence of a fix.
function validateFixVerification(fv, label) {
  const errors = [];
  if (!isPlainObject(fv)) {
    return [label + ' must be an object {pocBefore, pocAfter, ' +
      'variantsTried, siblingPathsChecked, regressionTest}'];
  }
  // `finding` is the top-level closure key; embedded records omit it.
  errors.push(...unknownKeyErrors(fv, new Set([
    'finding', 'pocBefore', 'pocAfter', 'marker', 'variantsTried',
    'siblingPathsChecked', 'regressionTest',
  ]), label));
  if (!POC_BEFORE.has(fv.pocBefore)) {
    errors.push(label + ': pocBefore must be one of ' + [...POC_BEFORE].join(', ') +
      ' (the PoC re-run on the pre-fix baseline)');
  }
  if (!POC_AFTER.has(fv.pocAfter)) {
    errors.push(label + ': pocAfter must be one of ' + [...POC_AFTER].join(', ') +
      ' (the same PoC re-run on the fixed build)');
  }
  if (fv.pocAfter === 'blocked' && fv.pocBefore !== 'reproduced') {
    errors.push(label + ': pocAfter "blocked" requires pocBefore ' +
      '"reproduced" — a PoC that never exploited the baseline proves ' +
      'nothing by failing after the fix');
  }
  if (typeof fv.marker !== 'string' || !fv.marker.trim() ||
      fv.marker.length > 200 || CONTROL_OR_BIDI.test(fv.marker)) {
    errors.push(label + ': marker must name the exact output marker the ' +
      'PoC emits when it exploits (<=200 chars), so before/after runs ' +
      'are judged on the marker, not on exit-code vibes');
  }
  if (!Number.isInteger(fv.variantsTried) || fv.variantsTried < 0 ||
      fv.variantsTried > 50) {
    errors.push(label + ': variantsTried must be an integer 0-50 ' +
      '(payload/route/auth-state variants of the same root cause)');
  }
  if (typeof fv.siblingPathsChecked !== 'boolean') {
    errors.push(label + ': siblingPathsChecked must be a boolean ' +
      '(the variant sweep over sibling paths ran, or it did not)');
  }
  const test = fv.regressionTest;
  if (test !== undefined && test !== null) {
    errors.push(...unknownKeyErrors(test, new Set(
      ['file', 'failsOnPreFix', 'name']), label + '.regressionTest'));
    if (!isPlainObject(test) || !isRepoRelativePath(test.file) ||
        /^(?:\.loupe|\.git)\//.test(test.file) ||
        isSecretCitationPath(test.file) ||
        !TEST_PATH.test(test.file)) {
      errors.push(label + ': regressionTest.file must be a canonical ' +
        'repository-relative test path (the durable asset is a test, ' +
        'not a diff inspection)');
    } else if (test.failsOnPreFix !== true) {
      errors.push(label + ': regressionTest.failsOnPreFix must be true ' +
        '(a test that has only ever passed pins nothing)');
    }
    if (isPlainObject(test) && test.name !== undefined &&
        (typeof test.name !== 'string' || !test.name.trim() ||
         test.name.length > 500 || CONTROL_OR_BIDI.test(test.name))) {
      errors.push(label + ': regressionTest.name must be a non-empty string <=500 chars');
    }
  }
  return errors;
}

// Closure is a conjunction, never a vibe: PoC reproduced on baseline,
// blocked after, at least two variants tried, sibling paths swept, and
// a regression test that fails on pre-fix code. Returns the missing
// pieces so the baseline can say exactly why a finding stays open.
function fixVerificationGaps(fv) {
  if (!isPlainObject(fv)) return ['no fixVerification recorded'];
  const gaps = [];
  if (fv.pocBefore !== 'reproduced') gaps.push('pocBefore is not "reproduced"');
  if (fv.pocAfter !== 'blocked') gaps.push('pocAfter is not "blocked"');
  if (!Number.isInteger(fv.variantsTried) || fv.variantsTried < 2) {
    gaps.push('fewer than 2 variants tried');
  }
  // The same bound validateFixVerification enforces (0-50),
  // enforced here too: closure judged on an unvalidated record
  // must not close on variantsTried 999 (round 25).
  if (Number.isInteger(fv.variantsTried) && fv.variantsTried > 50) {
    gaps.push('variantsTried exceeds the 50 bound');
  }
  if (fv.siblingPathsChecked !== true) gaps.push('sibling paths not checked');
  if (!isPlainObject(fv.regressionTest) ||
      fv.regressionTest.failsOnPreFix !== true) {
    gaps.push('no regression test that fails on pre-fix code');
  } else if (!isRepoRelativePath(fv.regressionTest.file) ||
      /^(?:\.loupe|\.git)\//.test(fv.regressionTest.file) ||
      isSecretCitationPath(fv.regressionTest.file) ||
      !TEST_PATH.test(fv.regressionTest.file)) {
    // A regression test cited at a production/secret/private
    // path is not a test, however complete the record looks:
    // the same test-path rule validateFixVerification applies,
    // enforced at closure so an unvalidated record cannot
    // close a baselined finding on src/a.js (round 25).
    gaps.push('regressionTest.file is not a canonical ' +
      'repository-relative test path');
  }
  return gaps;
}

function validatePocFields(finding, label, verdict) {
  const errors = [];
  const poc = finding.poc;
  if (poc !== undefined) {
    if (!isPlainObject(poc)) {
      errors.push(label + ': poc must be an object {artifact, bounded, ' +
        'usesLiveCredentials, usesRealData, marker, reproducesOnBaseline}');
    } else {
      errors.push(...unknownKeyErrors(poc, new Set([
        'artifact', 'bounded', 'usesLiveCredentials', 'usesRealData',
        'marker', 'reproducesOnBaseline',
      ]), label + '.poc'));
      if (!isRepoRelativePath(poc.artifact) ||
          isSecretCitationPath(poc.artifact) ||
          // An artifact under node_modules/dist (or another
          // skipped/ephemeral tree) is third-party or build
          // output: it is not hashed, vanishes on reinstall,
          // and proves nothing about this repo. .loupe/poc/
          // is the private home; baseline records its hash.
          poc.artifact.split('/').some(isPocEphemeralDir) ||
          isPocEphemeralArtifact(poc.artifact)) {
        errors.push(label + ': poc.artifact must be a canonical ' +
          'repository-relative path (e.g. .loupe/poc/<id>.js), never a ' +
          'secret-named file or under node_modules/dist/build ' +
          '(ephemeral trees are not proof)');
      }
      if (poc.bounded !== true) {
        errors.push(label + ': poc.bounded must be true (the PoC stops ' +
          'at proof: one record, one marker, no exfiltration, no ' +
          'persistence, no lateral movement)');
      }
      if (poc.usesLiveCredentials !== false) {
        errors.push(label + ': poc.usesLiveCredentials must be false ' +
          '(synthetic accounts/tokens only; a PoC needing a real ' +
          'credential is a waiver, not a PoC)');
      }
      if (poc.usesRealData !== false) {
        errors.push(label + ': poc.usesRealData must be false ' +
          '(seeded/synthetic data only)');
      }
      if (typeof poc.marker !== 'string' || !poc.marker.trim() ||
          poc.marker.length > 200 || CONTROL_OR_BIDI.test(poc.marker) ||
          isPlaceholderText(poc.marker)) {
        errors.push(label + ': poc.marker must name the exact output ' +
          'marker emitted on exploitation (<=200 chars, not a placeholder)');
      }
      if (typeof poc.reproducesOnBaseline !== 'boolean') {
        errors.push(label + ': poc.reproducesOnBaseline must be a boolean ' +
          '(the PoC was run against the pre-fix baseline)');
      } else if (verdict === 'confirmed' && poc.reproducesOnBaseline !== true) {
        errors.push(label + ': a confirmed finding\'s poc must ' +
          'reproducesOnBaseline — an unrun or non-reproducing PoC is a ' +
          'sketch, and the finding is conditional at best');
      }
    }
  }
  const waiver = finding.pocWaiver;
  if (waiver !== undefined) {
    errors.push(...unknownKeyErrors(waiver, new Set(['reason']),
      label + '.pocWaiver'));
    if (!isPlainObject(waiver) || typeof waiver.reason !== 'string' ||
        !waiver.reason.trim() || waiver.reason.length > 1000 ||
        CONTROL_OR_BIDI.test(waiver.reason)) {
      errors.push(label + ': pocWaiver must be {reason} with a non-empty ' +
        'reason <=1000 chars (why no bounded PoC is possible)');
    } else if (isPlaceholderText(waiver.reason)) {
      errors.push(label + ': pocWaiver.reason is a placeholder ' +
        '(value redacted); a waiver needs a real reason ' +
        'no bounded PoC is possible, not a deferral');
    }
    if (poc !== undefined) {
      errors.push(label + ': poc and pocWaiver are alternatives; ' +
        'record the artifact or the waiver, not both');
    }
    if (finding.confidence === 'CONFIRMED') {
      errors.push(label + ': pocWaiver demotes confidence — a waived ' +
        'CRITICAL/HIGH finding is LIKELY at best, never CONFIRMED ' +
        'without a reproducing PoC');
    }
  }
  // The tier rule itself.
  if (verdict === 'confirmed' &&
      ['CRITICAL', 'HIGH'].includes(finding.severity) &&
      poc === undefined && waiver === undefined) {
    errors.push(label + ': ' + finding.severity + ' confirmed requires ' +
      'a bounded poc artifact or an explicit pocWaiver (which demotes ' +
      'confidence below CONFIRMED)');
  }
  const trace = finding.trace;
  if (trace !== undefined) {
    if (!isPlainObject(trace)) {
      errors.push(label + ': trace must be an object {source, sink, precondition}');
    } else {
      errors.push(...unknownKeyErrors(trace, new Set(
        ['source', 'sink', 'precondition']), label + '.trace'));
      for (const field of ['source', 'sink', 'precondition']) {
        if (typeof trace[field] !== 'string' || !trace[field].trim() ||
            trace[field].length > 1000 || CONTROL_OR_BIDI.test(trace[field])) {
          errors.push(label + ': trace.' + field +
            ' must be a non-empty string <=1000 chars');
        } else if (isPlaceholderText(trace[field])) {
          errors.push(label + ': trace.' + field +
            ' is a placeholder (value redacted); a confirmed ' +
            'trace names the exact source, sink, ' +
            'and precondition, not a deferral');
        }
      }
    }
  }
  if (verdict === 'confirmed' &&
      ['MEDIUM', 'LOW'].includes(finding.severity) && trace === undefined) {
    errors.push(label + ': ' + finding.severity + ' confirmed requires ' +
      'an exact trace {source, sink, precondition} (no PoC needed at ' +
      'this tier, but the path and its precondition are named exactly)');
  }
  if (finding.fixVerification !== undefined) {
    errors.push(...validateFixVerification(
      finding.fixVerification, label + '.fixVerification'));
    if (isPlainObject(finding.fixVerification) && isPlainObject(poc) &&
        typeof poc.marker === 'string' &&
        finding.fixVerification.marker !== poc.marker) {
      errors.push(label + ': fixVerification.marker must match poc.marker ' +
        '(the same PoC, judged on the same marker, before and after)');
    }
  }
  return errors;
}

// Shared by findings.json and the baseline record, so a crafted
// baseline cannot store a spec verdict the schema would reject.
function validateSpecVerdict(specVerdict, label, verdict) {
  if (specVerdict === undefined) return [];
  if (!isPlainObject(specVerdict)) {
    return [label + ': specVerdict must be an object ' +
      '{verdict, requirement, source}'];
  }
  const errors = [];
  for (const field of Object.keys(specVerdict)) {
    if (!SPEC_VERDICT_FIELDS.has(field)) {
      errors.push(label + ': specVerdict.' + field +
        ' is not a known field (verdict, requirement, source)');
    }
  }
  if (!SPEC_VERDICTS.has(specVerdict.verdict)) {
    errors.push(label + ': specVerdict.verdict must be one of ' +
      [...SPEC_VERDICTS].join(', '));
  }
  for (const [field, max] of [['requirement', 1000], ['source', 500]]) {
    const value = specVerdict[field];
    if (typeof value !== 'string' || !value.trim() ||
        value.length > max || CONTROL_OR_BIDI.test(value)) {
      errors.push(label + ': specVerdict.' + field +
        ' must be a non-empty string <=' + max + ' chars (' +
        (field === 'requirement'
          ? 'one atomic requirement, compound claims split'
          : 'where the spec states it, e.g. docs/spec.md#auth') + ')');
    }
  }
  if (specVerdict.verdict === 'undecidable' && verdict === 'confirmed') {
    errors.push(label + ': specVerdict "undecidable" cannot carry a ' +
      'confirmed verdict — name the deciding evidence and stay ' +
      'conditional/unclear until it exists');
  }
  return errors;
}

const FINDING_FIELDS = new Set([
  'id', 'kind', 'category', 'title', 'attackPath', 'impact', 'fix',
  'severity', 'confidence', 'verdict', 'verdictReason', 'condition',
  'file', 'lineStart', 'lineEnd', 'sink', 'invariants', 'entryPoint',
  'evidenceLevel', 'variantOf', 'family', 'variant_query', 'standards',
  'specVerdict', 'outcome', 'outcomeReason', 'outcomeExpiresAt',
  'outcomeScope', 'outcomeOwner', 'control', 'scannerEvidence', 'poc', 'pocWaiver',
  'trace', 'fixVerification',
]);

function validateFinding(finding, index, options = {}) {
  const label = 'findings[' + index + ']';
  if (!isPlainObject(finding)) return [label + ' must be an object'];
  const errors = unknownKeyErrors(finding, FINDING_FIELDS, label);
  for (const field of ['id', 'category', 'title', 'attackPath', 'impact', 'fix']) {
    requireString(errors, finding, field, label, field === 'category' ? 200 : MAX_STRING);
  }
  // Identity fields must survive fingerprint normalization, otherwise
  // distinct findings collide into one fingerprint and hide each other.
  for (const field of ['category', 'title']) {
    if (typeof finding[field] === 'string' && finding[field].trim() &&
        !normalizeForFingerprint(finding[field])) {
      errors.push(label + ': ' + field + ' must contain letters or digits');
    }
  }
  if (!SEVERITIES.has(finding.severity)) {
    errors.push(label + ': severity must be one of ' + [...SEVERITIES].join(', '));
  }
  if (!CONFIDENCES.has(finding.confidence)) {
    errors.push(label + ': confidence must be one of ' + [...CONFIDENCES].join(', '));
  }
  // Second check is mandatory at MEDIUM and above; LOW/INFO may be
  // explicitly unchecked instead of claiming a verdict nobody gave.
  const verdict = finding.verdict === undefined ? 'unchecked' : finding.verdict;
  if (!VERDICTS.has(verdict)) {
    errors.push(label + ': verdict must be one of ' + [...VERDICTS].join(', '));
  } else if (verdict === 'unchecked' && !['LOW', 'INFO'].includes(finding.severity)) {
    errors.push(label + ': verdict is required for MEDIUM and above (second check)');
  }
  if (!isRepoRelativePath(finding.file)) {
    errors.push(label + ': file must be a canonical repository-relative path');
  }
  if (!Number.isInteger(finding.lineStart) || finding.lineStart < 1 || finding.lineStart > 10000000) {
    errors.push(label + ': lineStart must be a positive integer');
  }
  if (finding.lineEnd !== undefined &&
      (!Number.isInteger(finding.lineEnd) || finding.lineEnd < finding.lineStart ||
       finding.lineEnd > 10000000)) {
    errors.push(label + ': lineEnd must be an integer >= lineStart');
  }
  if (finding.sink !== undefined &&
      (typeof finding.sink !== 'string' || finding.sink.length > 1000 ||
       !normalizeForFingerprint(finding.sink) || CONTROL_OR_BIDI.test(finding.sink))) {
    errors.push(label + ': sink must be <=1000 chars with letters or digits when present');
  }
  if (verdict === 'conditional' || finding.condition !== undefined) {
    requireString(errors, finding, 'condition', label);
    if (typeof finding.condition === 'string' &&
        finding.condition.trim() &&
        isPlaceholderText(finding.condition)) {
      errors.push(label + ': condition is a placeholder ' +
        '(value redacted); a conditional verdict ' +
        'states the real condition it depends on');
    }
  }
  if (verdict === 'refuted' || finding.verdictReason !== undefined) {
    requireString(errors, finding, 'verdictReason', label);
    // A bare assent verdictReason ("trust me") is not
    // schema-invalid: it is closure-pending evidence the
    // baseline judges (no control citation, no closure).
    // As an outcomeReason it is placeholder filler and
    // suppresses nothing (round 43).
    if (typeof finding.verdictReason === 'string' &&
        finding.verdictReason.trim() &&
        !/^trust\s+(?:me|us)[.!]?$/i
          .test(finding.verdictReason.trim()) &&
        isPlaceholderText(finding.verdictReason)) {
      errors.push(label + ': verdictReason is a placeholder ' +
        '(value redacted); a refutation needs ' +
        'a real reason a reviewer can check');
    }
  }
  if (finding.invariants !== undefined) {
    if (!Array.isArray(finding.invariants) || finding.invariants.length > 20 ||
        finding.invariants.some((id) => typeof id !== 'string' || !INVARIANT_ID.test(id)) ||
        new Set(finding.invariants).size !== finding.invariants.length) {
      errors.push(label + ': invariants must be an array of at most 20 unique ' +
        'INV-n ids cited from SECURITY_MODEL.md');
    }
  }
  // Optional entry-point label from the inventory (scripts/entry-points.js),
  // e.g. "POST /transfer" or an MCP tool name: ties the finding to the
  // surface an attacker reaches it through. Label only; not identity.
  if (finding.entryPoint !== undefined &&
      (typeof finding.entryPoint !== 'string' || !finding.entryPoint.trim() ||
       finding.entryPoint.length > 500 || CONTROL_OR_BIDI.test(finding.entryPoint))) {
    errors.push(label + ': entryPoint must be a non-empty string <=500 chars');
  }
  if (finding.evidenceLevel !== undefined && !EVIDENCE_LEVELS.has(finding.evidenceLevel)) {
    errors.push(label + ': evidenceLevel must be one of ' + [...EVIDENCE_LEVELS].join(', '));
  }
  errors.push(...validateVariantFields(finding, label,
    typeof finding.category === 'string' && typeof finding.file === 'string' &&
    typeof finding.title === 'string' ? fingerprint(finding) : null));
  // Standards tagging (CWE + edition-pinned OWASP ids, or explicit
  // not_applicable): optional for documents written before tagging
  // existed, strict when present. See docs/standards-coverage.md.
  errors.push(...validateStandards(finding.standards, label,
    finding.severity));
  errors.push(...validateSpecVerdict(finding.specVerdict, label, verdict));
  errors.push(...validateOutcomeFields(finding, label, verdict, options));
  errors.push(...validatePocFields(finding, label, verdict));
  return errors;
}

function verdictOf(finding) {
  return finding.verdict === undefined ? 'unchecked' : finding.verdict;
}

// Returns a list of human-readable errors; empty means valid.
function validateFindings(doc, options = {}) {
  if (!isPlainObject(doc)) return ['findings document must be a JSON object'];
  const errors = unknownKeyErrors(doc, new Set([
    'version', 'generatedAt', 'gaps', 'coverage', 'fixVerifications',
    'findings',
  ]), 'findings document');
  if (doc.version !== 1) errors.push('version must be 1');
  if (doc.generatedAt !== undefined &&
      (typeof doc.generatedAt !== 'string' || !ISO_DATE.test(doc.generatedAt) ||
       Number.isNaN(Date.parse(doc.generatedAt)) ||
       !validCalendarDate(doc.generatedAt.slice(0, 10)))) {
    errors.push('generatedAt must be an ISO 8601 date-time string when present');
  }
  // Gaps are coverage that did not happen (scanner failed, surface not
  // inspected, evidence unavailable) — never findings, and never clean.
  // A document with gaps is incomplete; CLIs surface that (exit 10).
  if (doc.gaps !== undefined) {
    if (!Array.isArray(doc.gaps) || doc.gaps.length > MAX_GAPS) {
      errors.push('gaps must be an array of at most ' + MAX_GAPS + ' entries');
    } else {
      doc.gaps.forEach((gap, index) => {
        const label = 'gaps[' + index + ']';
        if (!isPlainObject(gap)) {
          errors.push(label + ' must be an object with scope and reason');
          return;
        }
        errors.push(...unknownKeyErrors(gap,
          new Set(['scope', 'reason', 'id']), label));
        requireString(errors, gap, 'scope', label, 1000);
        requireString(errors, gap, 'reason', label);
        if (gap.id !== undefined) requireString(errors, gap, 'id', label, 200);
      });
    }
  }
  // Coverage ledger-lite: units (surface x trust boundary x attack
  // class) + not_inspected. Optional for older documents; when present
  // the covered-evidence rule is enforced. See scripts/coverage.js.
  errors.push(...validateCoverage(doc.coverage));
  // A covered unit whose check raised a finding, in a document
  // with no security findings at all, is a contradiction: either
  // the finding was dropped or the check result is fabricated.
  // (Design findings do not satisfy a security coverage check.)
  if (isPlainObject(doc.coverage) && Array.isArray(doc.coverage.units) &&
      doc.coverage.units.some((unit) => isPlainObject(unit) &&
        Array.isArray(unit.checks) && unit.checks.some((check) =>
          isPlainObject(check) && check.result === 'finding_raised')) &&
      !(Array.isArray(doc.findings) && doc.findings.some((finding) =>
        isPlainObject(finding) && finding.kind !== 'design' &&
        verdictOf(finding) !== 'refuted'))) {
    errors.push('coverage check result "finding_raised" but the ' +
      'document records no non-refuted security findings; a ' +
      'refuted finding does not satisfy a raised check — the ' +
      'raised finding is missing or the check result is wrong');
  }
  // Closure evidence for baselined findings: one fixVerification per
  // fingerprint. The finding itself may be absent from this document
  // (that is the point — it was fixed); the record is what lets the
  // baseline close it. Absence alone never closes CRITICAL/HIGH.
  if (doc.fixVerifications !== undefined) {
    if (!Array.isArray(doc.fixVerifications) ||
        doc.fixVerifications.length > MAX_FINDINGS) {
      errors.push('fixVerifications must be an array of at most ' +
        MAX_FINDINGS + ' entries');
    } else {
      const seenFv = new Set();
      doc.fixVerifications.forEach((fv, index) => {
        const label = 'fixVerifications[' + index + ']';
        if (!isPlainObject(fv) || typeof fv.finding !== 'string' ||
            !FINGERPRINT_ID.test(fv.finding)) {
          errors.push(label + ': finding must be a loupe-<16 hex> ' +
            'fingerprint of the baselined finding being closed');
          return;
        }
        if (seenFv.has(fv.finding)) {
          errors.push(label + ': duplicate fixVerification for ' + fv.finding);
        }
        seenFv.add(fv.finding);
        errors.push(...validateFixVerification(fv, label));
      });
    }
  }
  if (!Array.isArray(doc.findings)) {
    errors.push('findings must be an array');
    return errors;
  }
  if (doc.findings.length > MAX_FINDINGS) {
    // Early exit at the cap: iterating a million-entry document to
    // build millions of error strings is a DoS, not validation.
    errors.push('findings exceeds ' + MAX_FINDINGS + ' entries');
    return errors;
  }
  const seenIds = new Set();
  const seenFingerprints = new Set();
  doc.findings.forEach((finding, index) => {
    // One envelope, two kinds: security findings (kind absent or
    // "security") and design findings (kind "design", own vocabulary
    // and fingerprint — see scripts/design-findings.js). Anything else
    // is rejected rather than silently graded on the wrong scale.
    const isDesign = isPlainObject(finding) && finding.kind === 'design';
    if (isPlainObject(finding) && finding.kind !== undefined &&
        finding.kind !== 'security' && !isDesign) {
      errors.push('findings[' + index + ']: kind must be "security" or "design"');
    }
    errors.push(...(isDesign
      ? validateDesignFinding(finding, index, options)
      : validateFinding(finding, index, options)));
    if (!isPlainObject(finding)) return;
    if (typeof finding.id === 'string') {
      if (seenIds.has(finding.id)) errors.push('findings[' + index + ']: duplicate id');
      seenIds.add(finding.id);
    }
    const identity = isDesign
      ? (typeof finding.ruleId === 'string' &&
         typeof finding.component === 'string' &&
         typeof finding.flow === 'string' &&
         typeof finding.invariant === 'string'
          ? designFingerprint(finding) : null)
      : (typeof finding.category === 'string' &&
         typeof finding.file === 'string' &&
         typeof finding.title === 'string' ? fingerprint(finding) : null);
    if (identity) {
      if (seenFingerprints.has(identity)) {
        errors.push('findings[' + index + ']: duplicate fingerprint ' +
          identity + (isDesign
            ? ' (same ruleId, component/flow, and invariant as an earlier finding)'
            : ' (same category, file, and sink/title as an earlier finding)'));
      }
      seenFingerprints.add(identity);
    }
  });
  // Variant family consistency inside one document: when the parent is
  // present, the variant's family must be the parent's root, and the
  // variantOf chain must not cycle. A parent absent from the document
  // (already fixed) is fine — the fingerprint link stands on its own.
  const byFingerprint = new Map();
  doc.findings.forEach((finding) => {
    if (isPlainObject(finding) && finding.kind !== 'design' &&
        typeof finding.category === 'string' &&
        typeof finding.file === 'string' &&
        typeof finding.title === 'string') {
      byFingerprint.set(fingerprint(finding), finding);
    }
  });
  // Memoized variant-chain cycle verdicts: each fingerprint is
  // walked once and path-compressed, so a 10k-long chain is
  // linear, not quadratic. A node whose chain enters a cycle
  // cycles too (the unmemoized walk would loop on it).
  const chainState = new Map(); // fingerprint -> true if cycles
  const chainCycles = (start) => {
    if (chainState.has(start)) return chainState.get(start);
    const pathNodes = [];
    const inPath = new Set();
    let cursor = start;
    let cycles = false;
    for (;;) {
      if (chainState.has(cursor)) { cycles = chainState.get(cursor); break; }
      if (inPath.has(cursor)) { cycles = true; break; }
      const node = byFingerprint.get(cursor);
      if (!node || typeof node.variantOf !== 'string') break;
      inPath.add(cursor);
      pathNodes.push(cursor);
      cursor = node.variantOf;
    }
    for (const node of pathNodes) chainState.set(node, cycles);
    return cycles;
  };
  doc.findings.forEach((finding, index) => {
    if (!isPlainObject(finding) || finding.kind === 'design' ||
        typeof finding.variantOf !== 'string') return;
    const label = 'findings[' + index + ']';
    const parent = byFingerprint.get(finding.variantOf);
    if (parent) {
      const root = typeof parent.family === 'string'
        ? parent.family : finding.variantOf;
      if (finding.family !== root) {
        errors.push(label + ': family must match the variantOf ' +
          'parent\'s family root (' + root + ')');
      }
    }
    // Cycle check is memoized across findings (chainState, built
    // once below the loop): walking the whole chain per finding
    // is O(n^2) on a 10k chain. Here we only read the verdict
    // for this finding's own fingerprint.
    const own = typeof finding.category === 'string' &&
      typeof finding.file === 'string' &&
      typeof finding.title === 'string' ? fingerprint(finding) : null;
    if (own && chainCycles(own)) {
      errors.push(label + ': variantOf chain cycles');
    }
  });
  return errors;
}

// Stable across re-runs and line moves: category + file + sink/title only.
// Rewording the title (or adding a sink later) changes identity by design.
function fingerprint(finding) {
  const basis = [
    normalizeForFingerprint(finding.category),
    String(finding.file || ''),
    normalizeForFingerprint(finding.sink || finding.title),
  ].join('|');
  return 'loupe-' + crypto.createHash('sha256').update(basis).digest('hex').slice(0, 16);
}

// Duplicate JSON keys: the one iterative implementation
// lives in lib.js (parseJsonStrict / findDuplicateJsonKeys,
// imported above and re-exported below) so loaders cannot
// drift on nesting depth or error wording.

// Git invocations on an untrusted repo must not execute repo config:
// core.fsmonitor / core.hooksPath in a crafted .git/config run code
// on stock git. Neutralize them (plus pager and ext:: transport) on
// every invocation and scrub environment that redirects git state.
const GIT_ENV_SCRUB = [
  'GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_OBJECT_DIRECTORY',
  'GIT_ALTERNATE_OBJECT_DIRECTORIES', 'GIT_COMMON_DIR', 'GIT_NAMESPACE',
  'GIT_CONFIG', 'GIT_CONFIG_COUNT', 'GIT_CONFIG_PARAMETERS',
  'GIT_CONFIG_SYSTEM', 'GIT_CONFIG_GLOBAL', 'GIT_CEILING_DIRECTORIES',
  'GIT_DISCOVERY_ACROSS_FILESYSTEM',
];
function gitInvocation(cwd, args) {
  const env = { ...process.env };
  for (const key of Object.keys(env)) {
    if (GIT_ENV_SCRUB.includes(key) || /^GIT_CONFIG_(KEY|VALUE)_\d+$/.test(key)) {
      delete env[key];
    }
  }
  env.GIT_TERMINAL_PROMPT = '0';
  env.GIT_PAGER = 'cat';
  env.PAGER = 'cat';
  return {
    command: 'git',
    args: [
      '-c', 'core.fsmonitor=',
      '-c', 'core.hooksPath=',
      '-c', 'core.pager=cat',
      '-c', 'protocol.ext.allow=never',
      '-C', cwd,
      ...args,
    ],
    env,
  };
}

// Read + parse + validate a findings file. Returns { doc, errors }.
function loadFindings(file, options = {}) {
  let raw;
  try {
    const stat = fs.lstatSync(file);
    if (!stat.isFile()) return { doc: null, errors: ['not a regular file'] };
    if (stat.size > MAX_FILE_BYTES) {
      return { doc: null, errors: ['file exceeds ' + MAX_FILE_BYTES + ' bytes'] };
    }
    raw = fs.readFileSync(file, 'utf8');
  } catch (error) {
    return { doc: null, errors: [error.message] };
  }
  let doc;
  try {
    doc = parseJsonStrict(raw);
  } catch (error) {
    return { doc: null, errors: [error.message] };
  }
  return { doc, errors: validateFindings(doc, options) };
}

function gapsOf(doc) {
  return doc && Array.isArray(doc.gaps) ? doc.gaps : [];
}

// Incomplete = coverage that did not happen was recorded: gaps, a
// not_inspected list, or ledger units not yet covered/decided. Such a
// document is partial, never a clean result (CLIs exit 10). A document
// with no ledger at all is not incomplete here — it predates the
// ledger; scripts/coverage.js is the gate that requires one.
// Covered units whose reviewed_paths no caller verified against a
// real tree are incomplete too (options.pathsVerified, PR #19 r2):
// no surface may call a fabricated ledger complete/clean.
function isIncomplete(doc, now = new Date(), options = {}) {
  if (isPartial(doc, {
    pathsVerified: options.pathsVerified === true,
  })) return true;
  // An unclear verdict is unfinished verification at any severity:
  // validate/SARIF/baseline/gate all surface it as incomplete (10),
  // never as a clean result.
  if (Boolean(doc) && Array.isArray(doc.findings) &&
      doc.findings.some((finding) => isPlainObject(finding) &&
        finding.kind !== 'design' && verdictOf(finding) === 'unclear')) {
    return true;
  }
  // An unchecked HIGH/MEDIUM (explicit or verdict absent) is
  // unfinished second-check verification, exactly like unclear:
  // incomplete everywhere (gate exit 10, never clean), even
  // when a caller skipped validateFindings, which already
  // requires a verdict at MEDIUM and above. LOW/INFO may stay
  // explicitly unchecked.
  if (Boolean(doc) && Array.isArray(doc.findings) &&
      doc.findings.some((finding) => isPlainObject(finding) &&
        finding.kind !== 'design' &&
        verdictOf(finding) === 'unchecked' &&
        ['CRITICAL', 'HIGH', 'MEDIUM'].includes(finding.severity))) {
    return true;
  }
  // A design hypothesis still waiting on evidence, or an acceptance
  // that expired and returned to open, is unfinished business: the run
  // is partial, never a clean design verdict.
  // An outcome past its expiry (accepted risk, recorded false positive)
  // is overdue for a fresh decision: partial, never silently renewed.
  const today = now.toISOString().slice(0, 10);
  if (Boolean(doc) && Array.isArray(doc.findings) &&
      doc.findings.some((finding) => isPlainObject(finding) &&
        finding.kind !== 'design' &&
        typeof finding.outcomeExpiresAt === 'string' &&
        finding.outcomeExpiresAt < today)) return true;
  return Boolean(doc) && Array.isArray(doc.findings) &&
    doc.findings.some((finding) => isPlainObject(finding) &&
      finding.kind === 'design' &&
      (designVerdictOf(finding) === 'needs-evidence' ||
       finding.status === 'needs-evidence' ||
       (['accepted-tradeoff', 'deferred-debt'].includes(finding.status) &&
        effectiveStatus(finding, now) === 'open')));
}

// Library only: running it directly is invalid usage (64),
// never a silent exit 0 that reads as a clean check.
if (require.main === module) {
  const usage = 'usage: findings.js is a library (findings ' +
    'schema/validation); run scripts/validate-findings.js ' +
    'instead';
  const gated = cliGate(process.argv.slice(2), {}, usage);
  process.exitCode = gated.exitCode !== undefined
    ? gated.exitCode : 64;
  if (gated.exitCode === undefined) console.error(usage);
}

module.exports = {
  SEVERITIES,
  VERDICTS,
  OUTCOMES,
  REJECTING_OUTCOMES,
  CWE_ID,
  ISO_DAY,
  MAX_FILE_BYTES,
  EVIDENCE_LEVELS,
  INVARIANT_ID,
  FINGERPRINT_ID,
  VARIANT_AXES,
  MAX_VARIANT_FILES,
  SPEC_VERDICTS,
  validateSpecVerdict,
  validateOutcomeFields,
  SCOPE_NEGATIONS,
  QUALIFIER_NEGATIONS,
  PLACEHOLDER_OWNER_TOKENS,
  ROLE_OWNER_TOKENS,
  PLACEHOLDER_NUMERIC_STEMS,
  validOwner, PLACEHOLDER_FIRST_NAMES,
  isSecretCitationPath,
  findDuplicateJsonKeys,
  parseJsonStrict,
  gitInvocation,
  validateVariantFields,
  validatePocFields,
  validateFixVerification,
  fixVerificationGaps,
  normalizeForFingerprint,
  validateFindings,
  verdictOf,
  gapsOf,
  isIncomplete,
  fingerprint,
  loadFindings,
};
