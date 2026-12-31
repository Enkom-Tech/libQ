// Run the actual workflow snippets locally, without Cargo builds or GitHub calls.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const workflow = readFileSync(new URL('../.github/workflows/pr.yml', import.meta.url), 'utf8');
function between(start, end) {
  const part = workflow.split(start)[1];
  assert.ok(part?.includes(end), start);
  return part.split(end)[0];
}
// `bash -e` without pipefail is what GitHub uses for a `run:` step that sets no `shell:`.
const bash = script => spawnSync('bash', ['-e', '-c', script], { encoding: 'utf8' });

const docs = between('Check documentation completeness', '- name: Check README examples')
  .split('run: |')[1];
const publicDocs = (status, message) => bash(`
  cargo() {
    if [[ "$*" == *--document-private-items* ]]; then return 0; fi
    echo "${message}" >&2
    return ${status}
  }
  ${docs}`);
test('docs: a failed public build fails the step and shows the error', () => {
  const run = publicDocs(42, 'error: doc build failed');
  assert.notEqual(run.status, 0);
  assert.match(run.stdout, /doc build failed/);
});
test('docs: missing documentation is counted and does not fail the step', () => {
  const run = publicDocs(0, 'warning: missing documentation for a struct');
  assert.equal(run.status, 0, run.stderr);
  assert.match(run.stdout, /WARNING: 1 items/);
});
test('docs: a clean build does not claim that everything is documented', () => {
  const run = publicDocs(0, '');
  assert.equal(run.status, 0, run.stderr);
  assert.match(run.stdout, /No missing documentation warnings reported/);
  assert.doesNotMatch(run.stdout, /All public APIs are documented/);
});

const verdict = between('# Determine overall status', '# Also in the log:')
  .replaceAll('>> pr-summary.md', '');
const comment = new Function('needs', 'summary',
  'const criticalJobs =' + between('const criticalJobs =', 'await github.rest.issues.createComment')
    + '\nreturn commentBody;');
const jobs = ['core-validation', 'security-validation', 'test-coverage', 'wasm-check', 'docs-validation'];
for (const job of jobs) {
  for (const result of ['success', 'failure', 'cancelled', 'skipped']) {
    const needs = Object.fromEntries(jobs.map(key => [key, { result: key === job ? result : 'success' }]));
    const pass = result === 'success' || (job === 'test-coverage' && result === 'skipped');
    test('summary: ' + job + ' ' + result, () => {
      const run = bash(verdict.replace(/\$\{\{ needs\.([\w-]+)\.result \}\}/g, (_, key) => needs[key].result));
      assert.equal(run.status, 0, run.stderr);
      assert.match(run.stdout, pass ? /Overall Status: PASSED/ : /Overall Status: FAILED/);
    });
    test('comment: ' + job + ' ' + result, () => {
      assert.match(comment(needs, ''), pass ? /validation passed!/ : /validation failed!/);
    });
  }
}
