import { test } from 'node:test';
import assert from 'node:assert/strict';
import { buildReport, redact } from '../../src/core/report.js';
import { analyze } from '../../src/core/analyze.js';
import { SAMPLES } from '../../src/core/samples.js';

test('redact masks emails, IBANs, card and phone numbers', () => {
  const { text, counts } = redact('Mail j.doe+x@example.co.uk, IBAN GB33 BUKB 2020 1555 5555 55, card 4111 1111 1111 1111, call +44 20 7946 0958. Code 482 913.');
  assert.equal(text, 'Mail [email], IBAN [IBAN], card [card number], call [phone]. Code 482 913.');
  assert.deepEqual(counts, { 'email address': 1, IBAN: 1, 'card number': 1, 'phone number': 1 });
});

test('reports are defanged and redacted by default', () => {
  for (const s of SAMPLES) {
    const rep = buildReport(analyze(s.text));
    assert.ok(!/\bhttps?:\/\//i.test(rep), `${s.id}: no clickable links`);
    assert.ok(!/you@example\.com/.test(rep), `${s.id}: emails masked`);
    assert.match(rep, /^SECONDLOOK REPORT/);
  }
  const mum = buildReport(analyze(SAMPLES.find((s) => s.id === 'hi-mum').text));
  assert.match(mum, /Looks like: The "Hi Mum" family scam/);
  const pp = buildReport(analyze(SAMPLES.find((s) => s.id === 'paypal-email').text));
  assert.match(pp, /hxxp:\/\/xn--pypal-4ve\[\.\]com/);
  assert.match(pp, /Checks: SPF=fail DKIM=none DMARC=fail/);
  assert.match(pp, /Attachments: PayPal_Secure_Form\.html/);
});

test('redaction can be turned off, and dismissed signals are recorded', () => {
  const text = SAMPLES.find((s) => s.id === 'paypal-email').text;
  const r = analyze(text);
  assert.match(buildReport(r, { redactPersonal: false }), /case-review-4471@proton\.me/);
  const key = r.active.find((s) => s.id === 'generic-greeting').key;
  assert.match(buildReport(analyze(text, { dismissed: [key] })), /Marked as expected by the reader: Does not use your name/);
});
