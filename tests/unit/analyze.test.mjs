import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { analyze, LEVELS, PLAYBOOKS } from '../../src/core/analyze.js';
import { SAMPLES } from '../../src/core/samples.js';

test('every example gives the documented result', () => {
  for (const s of SAMPLES) {
    const r = analyze(s.text);
    assert.equal(r.level, s.expect.level, s.id);
    assert.equal(r.playbook?.id ?? null, s.expect.playbook, s.id);
    for (const id of s.expect.ids) assert.ok(r.active.some((x) => x.id === id), `${s.id} should contain ${id}`);
    if (s.expect.level === 'low') assert.equal(r.strong, 0, s.id);
  }
});

test('the examples folder matches the built-in examples', () => {
  const files = readdirSync('examples');
  assert.equal(files.length, SAMPLES.length);
  for (const s of SAMPLES) {
    const f = files.find((x) => x.startsWith(`${s.id}.`));
    assert.ok(f, s.id);
    assert.equal(readFileSync(`examples/${f}`, 'utf8'), s.text, s.id);
  }
});

test('every playbook is reachable from at least one example', () => {
  const found = new Set(SAMPLES.map((s) => analyze(s.text).playbook?.id).filter(Boolean));
  for (const p of PLAYBOOKS.filter((x) => x.id !== 'prize')) assert.ok(found.has(p.id), p.id);
  assert.equal(analyze('You have won a prize! Claim your prize at https://lucky-draw.top/claim').playbook.id, 'prize');
});

test('dismissing a signal lowers the assessment and can be undone', () => {
  const text = SAMPLES.find((s) => s.id === 'es-code').text;
  const before = analyze(text);
  const key = before.active.find((s) => s.id === 'otp-request').key;
  const after = analyze(text, { dismissed: [key] });
  assert.ok(after.score < before.score);
  assert.equal(after.playbook, null);
  assert.equal(after.level, 'low');
  assert.ok(after.signals.find((s) => s.key === key).dismissed, 'still listed as dismissed');
  assert.deepEqual(analyze(text, { dismissed: [] }).score, before.score);
});

test('every level explains its uncertainty and gives next steps', () => {
  for (const level of Object.keys(LEVELS)) assert.ok(LEVELS[level].uncertainty.length > 40);
  for (const s of SAMPLES) {
    const r = analyze(s.text);
    assert.ok(r.advice.now.length >= 2, s.id);
    assert.ok(r.advice.now.at(-1).title === 'Report it');
    assert.equal(r.advice.already.length, 3);
  }
});

test('advice follows the situation', () => {
  const titles = (id) => analyze(SAMPLES.find((s) => s.id === id).text).advice.now.map((a) => a.title);
  assert.ok(titles('hi-mum').includes('Call the number you already have'));
  assert.ok(titles('es-code').includes('Never pass on a code'));
  assert.ok(titles('tech-support').includes('Do not install anything'));
  assert.ok(titles('ceo-gift-cards').includes('Confirm payments by voice'));
  const go = analyze(SAMPLES.find((s) => s.id === 'parcel').text).advice.now.find((a) => a.title === 'Go there yourself');
  assert.match(go.text, /dhl\.com/);
});

test('reassurance is honest and never shown for high risk', () => {
  const gh = analyze(SAMPLES.find((s) => s.id === 'github').text);
  assert.ok(gh.good.some((g) => /real GitHub website/.test(g)));
  assert.ok(gh.good.some((g) => /DMARC/.test(g)));
  assert.deepEqual(analyze(SAMPLES[0].text).good, []);
});

test('dangerous attachments in raw emails', () => {
  const mk = (name, body = 'See attached.') => `From: a@example.com\nSubject: x\nContent-Type: multipart/mixed; boundary=Z\n\n--Z\nContent-Type: text/plain\n\n${body}\n--Z\nContent-Disposition: attachment; filename="${name}"\n\nAAAA\n--Z--\n`;
  const id = (name, body) => analyze(mk(name, body)).active.filter((s) => s.group === 'attachment').map((s) => `${s.id}:${s.strength}`);
  assert.deepEqual(id('invoice.pdf.exe'), ['attachment-double-ext:strong']);
  assert.deepEqual(id('setup.iso'), ['attachment-dangerous:strong']);
  assert.deepEqual(id('budget.xlsm'), ['attachment-macro:moderate']);
  assert.deepEqual(id('files.zip'), ['attachment-archive:weak']);
  assert.deepEqual(id('files.zip', 'The password to open the attached zip is 1234'), ['attachment-archive:moderate']);
  assert.deepEqual(id('report.pdf'), []);
});

test('sender checks: display-name tricks, reply-to, auth results', () => {
  const r = analyze('From: "support@paypal.com" <x@random-mail.example>\nReply-To: y@other.example\nAuthentication-Results: mx; spf=softfail; dkim=fail; dmarc=fail\nSubject: hi\n\nhello');
  const ids = r.active.map((s) => s.id);
  for (const id of ['sender-name-mismatch', 'sender-reply-to', 'auth-dmarc', 'auth-dkim', 'auth-spf']) assert.ok(ids.includes(id), id);
  const ok = analyze('From: Anna Rossi <anna@example.com>\nSubject: lunch\n\nLunch at 1?');
  assert.deepEqual(ok.active, []);
});

test('robust and fast on large or random input', () => {
  const big = SAMPLES.map((s) => s.text).join('\n').repeat(40).slice(0, 200_000);
  const t0 = performance.now();
  analyze(big);
  assert.ok(performance.now() - t0 < 3000, 'analyses 200 000 characters in under 3 s');
  let seed = 7;
  const rnd = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
  const alphabet = 'aé€£ <>"\'/:.@-_=?&%#\n\tx0Zçñ😀http://www.';
  for (let i = 0; i < 300; i++) {
    let s = i % 3 === 0 ? 'From: a@b.c\nSubject: x\n\n' : '';
    for (let j = 0; j < 200; j++) s += alphabet[Math.floor(rnd() * alphabet.length)];
    assert.doesNotThrow(() => analyze(s));
  }
});
