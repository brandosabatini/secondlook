import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseEmail, looksLikeEmail, decodeWords, htmlLinks, htmlToText, parseAddress, parseHeaders } from '../../src/core/email.js';

test('detects raw emails, not chat messages', () => {
  assert.ok(looksLikeEmail('From: a@b.com\nSubject: hi\n\nbody'));
  assert.ok(looksLikeEmail('\n\nReturn-Path: <x@y.z>\nFrom: a@b.com\n\nbody'));
  assert.ok(!looksLikeEmail('From: Mum\nare you there?'));
  assert.ok(!looksLikeEmail('Hi, can we talk?'));
});

test('unfolds headers and decodes encoded words', () => {
  const h = parseHeaders('Subject: part one\n  part two\nFrom: x@y.z');
  assert.equal(h[0].value, 'part one part two');
  assert.equal(decodeWords('=?UTF-8?B?WW91ciBhY2NvdW50IGhhcyBiZWVuIGxpbWl0ZWQg4pqg?='), 'Your account has been limited ⚠');
  assert.equal(decodeWords('=?utf-8?Q?Caf=C3=A9_ouvert?='), 'Café ouvert');
  assert.equal(decodeWords('=?utf-8?Q?a?= =?utf-8?Q?b?='), 'ab');
  assert.equal(decodeWords('=?iso-8859-1?Q?Pe=F1a?='), 'Peña');
});

test('parses addresses with display names', () => {
  assert.deepEqual(parseAddress('"PayPal Service" <Service@Paypa1-Security.com>'), { name: 'PayPal Service', address: 'service@paypa1-security.com', domain: 'paypa1-security.com', raw: '"PayPal Service" <Service@Paypa1-Security.com>' });
  assert.equal(parseAddress('bob@example.com (Bob)').domain, 'example.com');
});

test('multipart email: quoted-printable HTML, base64 text, attachments, auth results', () => {
  const raw = [
    'Authentication-Results: mx; spf=pass smtp.mailfrom=x.com; dkim=fail; dmarc=fail header.from=x.com',
    'From: "Shop" <news@x.com>', 'Reply-To: help@y.net', 'Subject: Hello', 'Content-Type: multipart/mixed; boundary="AA"', '',
    '--AA', 'Content-Type: multipart/alternative; boundary="BB"', '',
    '--BB', 'Content-Type: text/plain; charset=utf-8', 'Content-Transfer-Encoding: base64', '', Buffer.from('Plain café text').toString('base64'),
    '--BB', 'Content-Type: text/html; charset=utf-8', 'Content-Transfer-Encoding: quoted-printable', '',
    '<p>Hi <a href=3D"https://evil.example/x">https://x.com/=', 'login</a></p>', '--BB--',
    '--AA', 'Content-Type: application/octet-stream', 'Content-Disposition: attachment; filename="invoice.pdf.exe"', '', 'AAAA', '--AA--', '',
  ].join('\r\n');
  const e = parseEmail(raw);
  assert.equal(e.body, 'Plain café text');
  assert.deepEqual(e.links, [{ href: 'https://evil.example/x', text: 'https://x.com/login' }]);
  assert.deepEqual(e.attachments, [{ filename: 'invoice.pdf.exe', type: 'application/octet-stream' }]);
  assert.deepEqual(e.auth, { spf: 'pass', dkim: 'fail', dmarc: 'fail' });
  assert.equal(e.replyTo.domain, 'y.net');
});

test('HTML is reduced to text without scripts, and links keep their visible text', () => {
  const html = '<style>p{}</style><script>alert(1)</script><p>Hello&nbsp;&amp; welcome</p><a href="https://a.example" ><b>Click</b> here</a><br><a href="mailto:x@y">mail</a><!-- <a href="https://hidden.example">x</a> -->';
  assert.equal(htmlToText(html), 'Hello & welcome\nClick here\nmail');
  assert.deepEqual(htmlLinks(html), [{ href: 'https://a.example', text: 'Click here' }]);
});

test('broken or hostile input does not throw', () => {
  for (const raw of ['From: x\n\n', 'From: a@b\nContent-Type: multipart/mixed; boundary=""\n\n--\n', 'From: a@b\nContent-Transfer-Encoding: base64\n\n@@@@', 'From: a@b\nSubject: =?bogus-charset?B?aGk=?=\n\nx']) {
    assert.doesNotThrow(() => parseEmail(raw));
  }
});
