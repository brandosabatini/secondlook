import { test } from 'node:test';
import assert from 'node:assert/strict';
import { punyDecode, toUnicodeHost, registrableDomain, analyzeUrl, findUrls, defang, skeleton, brandImpersonation } from '../../src/core/url.js';

const ids = (url, shown) => analyzeUrl(url, shown).findings.map((f) => f.id);

test('punycode decodes RFC 3492 labels', () => {
  assert.equal(punyDecode('mnchen-3ya'), 'münchen');
  assert.equal(punyDecode('pypal-4ve'), 'pаypal'); // Cyrillic а
  assert.equal(toUnicodeHost('www.xn--mnchen-3ya.de'), 'www.münchen.de');
  assert.equal(toUnicodeHost('xn--garbage!!.com'), 'xn--garbage!!.com', 'invalid punycode is left alone');
});

test('registrable domain handles multi-part suffixes and IPs', () => {
  assert.equal(registrableDomain('login.paypal.com'), 'paypal.com');
  assert.equal(registrableDomain('www.amazon.co.uk'), 'amazon.co.uk');
  assert.equal(registrableDomain('a.b.c.example.com.'), 'example.com');
  assert.equal(registrableDomain('evil.github.io'), 'evil.github.io');
  assert.equal(registrableDomain('10.0.0.1'), '10.0.0.1');
});

test('skeleton undoes common look-alike tricks', () => {
  assert.equal(skeleton('paypa1'), 'paypal');
  assert.equal(skeleton('rnicrosoft'), 'microsoft');
  assert.equal(skeleton('аррle'), 'apple');
  assert.equal(skeleton('g00gle'), 'google');
});

test('official sites produce no findings', () => {
  for (const u of ['https://www.paypal.com/signin', 'https://login.microsoftonline.com/common', 'https://www.amazon.co.uk/your-orders', 'https://github.com/settings/keys', 'https://www.netflix.com/privacy', 'https://www.poste.it']) {
    const r = analyzeUrl(u);
    assert.deepEqual(r.findings, [], u);
    assert.ok(r.official, u);
  }
});

test('ordinary unknown sites are not accused of impersonation', () => {
  for (const u of ['https://pineapple.com', 'https://www.bbc.co.uk/news', 'https://example.org/apple-pie', 'https://snapple.com', 'https://docs.python.org/3/']) {
    assert.ok(!ids(u).some((i) => i.startsWith('url-brand')), u);
  }
});

test('brand impersonation: look-alike, contains, typo, subdomain, mixed script', () => {
  assert.deepEqual(ids('https://paypa1.com/login'), ['url-brand-lookalike']);
  assert.ok(ids('https://dhl-redelivery-uk.top/pay').includes('url-brand-contains'));
  assert.ok(ids('https://amazom.com').includes('url-brand-typo'));
  assert.ok(ids('https://paypal.com.account-check.top/x').includes('url-brand-subdomain'));
  const mixed = ids('http://xn--pypal-4ve.com/signin');
  assert.ok(mixed.includes('url-mixed-script') && mixed.includes('url-brand-lookalike'));
  assert.equal(brandImpersonation('paypal.com'), null);
});

test('structural link tricks', () => {
  assert.ok(ids('https://www.paypal.com@evil.example/login').includes('url-userinfo'));
  assert.equal(analyzeUrl('https://www.paypal.com@evil.example/login').domain, 'evil.example');
  assert.ok(ids('http://192.168.4.20/bank').includes('url-ip'));
  assert.ok(ids('https://bit.ly/3xYz').includes('url-shortener'));
  assert.ok(ids('https://invoice.zip').includes('url-file-tld'));
  assert.ok(ids('https://example.com:8443/a').includes('url-port'));
  assert.ok(ids('https://a.b.c.d.example.com').includes('url-deep-subdomain'));
  assert.deepEqual(ids('javascript:alert(1)'), ['url-script']);
  assert.ok(ids('https://ex%61mple.com').includes('url-encoded-host'));
});

test('redirect parameters are followed (as text) and the target analysed', () => {
  const r = analyzeUrl('https://www.google.com/url?q=https%3A%2F%2Fpaypa1.top%2Flogin');
  assert.equal(r.redirect.domain, 'paypa1.top');
  const f = r.findings.map((x) => x.id);
  assert.ok(f.includes('url-redirect') && f.includes('url-brand-lookalike'));
  assert.equal(r.findings.find((x) => x.id === 'url-redirect').strength, 'strong');
});

test('link text that names a different site is caught', () => {
  assert.ok(ids('https://evil.example/x', 'https://www.paypal.com/signin').includes('url-text-mismatch'));
  assert.ok(!ids('https://www.paypal.com/signin', 'paypal.com').includes('url-text-mismatch'));
  assert.ok(!ids('https://evil.example/x', 'Click here').includes('url-text-mismatch'));
});

test('findUrls: schemes, www, bare domains, punctuation, emails', () => {
  const got = findUrls('Go to https://x.org/a_(b). Or www.test.com, or paypal-help.top/verify! Mail a@b.com. (www.y.com)').map((u) => u.raw);
  assert.deepEqual(got, ['https://x.org/a_(b)', 'www.test.com', 'paypal-help.top/verify', 'www.y.com']);
  assert.deepEqual(findUrls('See you at 8.30, ok? Version 1.2.3 of node.js').map((u) => u.raw), []);
});

test('defang makes links unclickable but readable', () => {
  assert.equal(defang('go to https://evil.com/a?b=c.d now'), 'go to hxxps://evil[.]com/a?b=c.d now');
  assert.equal(defang('www.x.co.uk'), 'www[.]x[.]co[.]uk');
  assert.equal(defang('write to me@example.com'), 'write to me@example.com');
});
