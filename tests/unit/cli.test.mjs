import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';

const run = (...args) => spawnSync(process.execPath, ['bin/secondlook.mjs', ...args], { encoding: 'utf8', env: { ...process.env, NO_COLOR: '1' } });

test('exit codes follow the assessment', () => {
  assert.equal(run('examples/friend.txt').status, 0);
  assert.equal(run('examples/parcel.txt').status, 2);
  assert.equal(run('examples/friend.txt', 'examples/paypal-email.eml').status, 2, 'worst result wins');
  assert.equal(run().status, 3);
  assert.equal(run('does-not-exist.eml').status, 3);
});

test('--json is machine-readable and defanged', () => {
  const r = run('--json', 'examples/paypal-email.eml');
  const j = JSON.parse(r.stdout);
  assert.equal(j.level, 'high');
  assert.equal(j.playbook, 'account');
  assert.equal(j.links[0].owner, 'xn--pypal-4ve.com');
  assert.ok(!/https?:\/\//.test(r.stdout));
});

test('reads from standard input', () => {
  const r = spawnSync(process.execPath, ['bin/secondlook.mjs', '-'], { input: 'Hola mamá, mi nuevo número. ¿Me haces una transferencia de 300 euros?', encoding: 'utf8' });
  assert.equal(r.status, 2);
  assert.match(r.stdout, /Hi Mum/);
});
