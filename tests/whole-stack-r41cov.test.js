'use strict';
// Round 41 coverage regression pins: todo/placeholder as
// domain nouns (singular noun-modifier phrases) in surface,
// trust_boundary, invariant/method, reason, and
// not_inspected scope/reason validate; marker spellings
// (bare TODO:/FIXME:/placeholder, TODO reason) stay invalid.
// Controls: src/todo.js reviewed path and the todo-items
// invariant from round 40.
const test = require('node:test');
const assert = require('node:assert/strict');
const { validateCoverage, partialReasons } =
  require('../scripts/coverage-ledger');
const unit = { id: 'api/todo/a01-2025',
  surface: 'GET /x', trust_boundary: 'tenant',
  attack_class: 'A01:2025', status: 'covered',
  reviewed_paths: ['src/todo.js'],
  checks: [{ invariant: 'todo items are owner-scoped',
    method: 'source trace of handler',
    result: 'no_issue_found' }] };
const errorsFor = (patch) =>
  validateCoverage({ units: [{ ...unit, ...patch }] });
const invariantErrors = (invariant) => errorsFor({
  checks: [{ ...unit.checks[0], invariant }] });

test('r41cov legit todo/placeholder noun fields validate', () => {
  assert.deepEqual(errorsFor({
    surface: 'POST /api/todo-items',
    trust_boundary: 'todo owner boundary',
    checks: [{ invariant: 'todo deletion requires owner',
      method: 'traced todo deletion handler',
      result: 'no_issue_found' }],
  }), []);
  assert.deepEqual(invariantErrors(
    'placeholder images are public'), []);
  assert.deepEqual(invariantErrors(
    'placeholder avatar contains no user data'), []);
  assert.deepEqual(invariantErrors(
    'todo deletion requires authorization'), []);
  assert.deepEqual(invariantErrors(
    'a todo can only be read by its owner'), []);
  assert.deepEqual(errorsFor({
    surface: 'POST /api/todo-item',
    trust_boundary: 'placeholder image boundary',
  }), []);
  assert.deepEqual(errorsFor({ status: 'deferred',
    reason: 'todo app surface reviewed' }), []);
  assert.deepEqual(errorsFor({ status: 'deferred',
    reason: 'placeholder image service reviewed' }), []);
  assert.deepEqual(validateCoverage({ units: [unit],
    not_inspected: [{ scope: 'POST /api/todo-items',
      reason: 'todo app surface reviewed' }] }), []);
  assert.deepEqual(validateCoverage({ units: [unit],
    not_inspected: [{ scope: 'placeholder image service',
      reason: 'scanner unavailable this round' }] }), []);
  // A rescued decided-away reason is not placeholder-partial.
  assert.ok(!partialReasons({ coverage: { units: [
    { ...unit, status: 'deferred',
      reason: 'todo app surface reviewed' }] } })
    .includes('placeholder_decided_away_reason'));
});

test('r41cov marker spellings stay invalid', () => {
  for (const invariant of [
    'TODO: check tenant isolation',
    'FIXME: check tenant isolation',
    'TODO check tenant isolation',
    'TODO',
    'placeholder',
    'todo items',
    'todo items pending review',
    'placeholder images tbd',
    'todo deletion requires owner approval',
    'placeholder text here',
  ]) {
    assert.ok(invariantErrors(invariant).length > 0, invariant);
  }
  for (const patch of [
    { surface: 'TODO' },
    { surface: 'TODO: /api/items' },
    { trust_boundary: 'placeholder' },
    { trust_boundary: 'todo reason' },
    { status: 'deferred', reason: 'TODO' },
    { status: 'deferred', reason: 'todo reason' },
    { status: 'deferred', reason: 'placeholder' },
    { status: 'deferred', reason: 'placeholder alone' },
    { status: 'deferred', reason: 'FIXME: decide later' },
    { status: 'deferred',
      reason: 'todo app surface requires owner' },
    { status: 'deferred',
      reason: 'TODO - app surface reviewed' },
  ]) {
    assert.ok(errorsFor(patch).length > 0, JSON.stringify(patch));
  }
  assert.ok(validateCoverage({ units: [unit],
    not_inspected: [{ scope: 'TODO',
      reason: 'scanner unavailable' }] }).length > 0);
  assert.ok(validateCoverage({ units: [unit],
    not_inspected: [{ scope: 'image service',
      reason: 'placeholder' }] }).length > 0);
});
