// URL "X-ray": finds links in text, decodes them and explains what is unusual.
// Pure functions, no network access: SecondLook never opens a link.
import { BRANDS, SHORTENERS, MULTI_PART_SUFFIXES, ABUSED_TLDS, FILE_LIKE_TLDS } from './data.js';

// ---------------------------------------------------------------- punycode
// RFC 3492 decoder, so "xn--pypal-4ve.com" can be shown as "pаypal.com".
const BASE = 36, TMIN = 1, TMAX = 26, SKEW = 38, DAMP = 700, INITIAL_BIAS = 72, INITIAL_N = 128;
function adapt(delta, numPoints, first) {
  let k = 0;
  delta = first ? Math.floor(delta / DAMP) : delta >> 1;
  delta += Math.floor(delta / numPoints);
  for (; delta > ((BASE - TMIN) * TMAX) >> 1; k += BASE) delta = Math.floor(delta / (BASE - TMIN));
  return Math.floor(k + ((BASE - TMIN + 1) * delta) / (delta + SKEW));
}
function digit(cp) {
  if (cp >= 48 && cp <= 57) return cp - 22;
  if (cp >= 65 && cp <= 90) return cp - 65;
  if (cp >= 97 && cp <= 122) return cp - 97;
  return BASE;
}
export function punyDecode(input) {
  const output = [];
  const basic = input.lastIndexOf('-');
  for (let j = 0; j < Math.max(basic, 0); j++) output.push(input.charCodeAt(j));
  let n = INITIAL_N, bias = INITIAL_BIAS, i = 0;
  for (let index = basic > 0 ? basic + 1 : 0; index < input.length;) {
    const oldi = i;
    for (let w = 1, k = BASE; ; k += BASE) {
      if (index >= input.length) throw new Error('bad punycode');
      const d = digit(input.charCodeAt(index++));
      if (d >= BASE) throw new Error('bad punycode');
      i += d * w;
      const t = k <= bias ? TMIN : k >= bias + TMAX ? TMAX : k - bias;
      if (d < t) break;
      w *= BASE - t;
    }
    const out = output.length + 1;
    bias = adapt(i - oldi, out, oldi === 0);
    n += Math.floor(i / out);
    i %= out;
    output.splice(i++, 0, n);
  }
  return String.fromCodePoint(...output);
}
export function toUnicodeHost(host) {
  return host.split('.').map((label) => {
    if (!/^xn--/i.test(label)) return label;
    try { return punyDecode(label.slice(4).toLowerCase()); } catch { return label; }
  }).join('.');
}

// --------------------------------------------------------- look-alike text
// Characters that look like Latin letters (a small, documented subset of Unicode confusables).
const CONFUSABLE = {
  'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'һ': 'h', 'ӏ': 'l', 'ո': 'n', 'ս': 'u', 'ԛ': 'q', 'ԝ': 'w',
  'ο': 'o', 'α': 'a', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ρ': 'p', 'τ': 't', 'υ': 'u', 'χ': 'x',
  'ı': 'i', 'ł': 'l', 'à': 'a', 'á': 'a', 'â': 'a', 'ä': 'a', 'å': 'a', 'è': 'e', 'é': 'e', 'ê': 'e', 'ë': 'e', 'ì': 'i', 'í': 'i', 'î': 'i', 'ï': 'i',
  'ò': 'o', 'ó': 'o', 'ô': 'o', 'ö': 'o', 'õ': 'o', 'ù': 'u', 'ú': 'u', 'û': 'u', 'ü': 'u', 'ñ': 'n', 'ç': 'c', 'ý': 'y',
};
/** Reduces a label to the ASCII letters a reader would "see": pаypa1 -> paypal. */
export function skeleton(label) {
  let s = '';
  for (const ch of label.toLowerCase()) s += CONFUSABLE[ch] ?? ch;
  return s.replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e').replace(/5/g, 's').replace(/4/g, 'a').replace(/7/g, 't').replace(/8/g, 'b');
}
export function scriptsOf(label) {
  const s = new Set();
  for (const ch of label) {
    if (/[a-z]/i.test(ch)) s.add('Latin');
    else if (/\p{Script=Cyrillic}/u.test(ch)) s.add('Cyrillic');
    else if (/\p{Script=Greek}/u.test(ch)) s.add('Greek');
    else if (/\p{Script=Armenian}/u.test(ch)) s.add('Armenian');
    else if (/\p{L}/u.test(ch) && !/\p{Script=Latin}/u.test(ch)) s.add('Other');
  }
  return [...s];
}
export function levenshtein(a, b) {
  if (a === b) return 0;
  const prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    let diag = prev[0];
    prev[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const tmp = prev[j];
      prev[j] = Math.min(prev[j] + 1, prev[j - 1] + 1, diag + (a[i - 1] === b[j - 1] ? 0 : 1));
      diag = tmp;
    }
  }
  return prev[b.length];
}

// ------------------------------------------------------------- domains
export function isIp(host) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || /^\[[0-9a-f:.]+\]$/i.test(host) || /^0x[0-9a-f]+$/i.test(host) || /^\d{8,10}$/.test(host);
}
/** The part of a host name its owner actually registered: login.paypal.com -> paypal.com, a.b.co.uk -> b.co.uk */
export function registrableDomain(host) {
  host = host.toLowerCase().replace(/\.$/, '');
  if (isIp(host)) return host;
  const parts = host.split('.');
  if (parts.length <= 2) return host;
  const last2 = parts.slice(-2).join('.');
  return MULTI_PART_SUFFIXES.has(last2) ? parts.slice(-3).join('.') : last2;
}
const OFFICIAL = new Map();
for (const b of BRANDS) for (const d of b.domains) OFFICIAL.set(d, b);
export function officialBrandFor(domain) { return OFFICIAL.get(domain) || null; }

/** Is this domain pretending to be a well-known organisation? Returns { brand, how } or null. */
export function brandImpersonation(host) {
  const unicode = toUnicodeHost(host.toLowerCase());
  const reg = registrableDomain(unicode);
  if (OFFICIAL.has(registrableDomain(host.toLowerCase()))) return null;
  const regLabel = reg.split('.')[0];
  const sub = unicode.slice(0, Math.max(0, unicode.length - reg.length - 1)).split('.').filter(Boolean);
  const tokens = regLabel.split('-').filter(Boolean);
  for (const b of BRANDS) {
    for (const key of b.keys) {
      const sk = skeleton(regLabel);
      // 1. Same letters after undoing look-alike characters: paypa1, pаypal (Cyrillic а), rnicrosoft
      if (regLabel !== key && sk === key) return { brand: b, how: 'lookalike' };
      // 2. Brand name glued to other words in an unrelated domain: paypal-security.com, dhl-redelivery.top
      if (tokens.length > 1 && tokens.some((t) => skeleton(t) === key)) return { brand: b, how: 'contains' };
      if (key.length >= 5 && regLabel !== key && (sk.startsWith(key) || (key.length >= 6 && sk.endsWith(key)))) return { brand: b, how: 'contains' };
      // 3. One letter off for longer names: amazom, micosoft
      if (key.length >= 6 && Math.abs(sk.length - key.length) <= 1 && levenshtein(sk, key) === 1) return { brand: b, how: 'typo' };
      // 4. Brand placed in front of another domain: paypal.com.account-check.top
      if (sub.some((s) => skeleton(s) === key)) return { brand: b, how: 'subdomain' };
    }
  }
  return null;
}

// ------------------------------------------------------------- finding links
const TLDS = 'com|net|org|info|biz|top|xyz|online|site|shop|store|app|dev|io|co|me|ly|gl|cc|tv|ru|cn|it|es|uk|de|fr|eu|nl|be|ch|at|pt|pl|us|ca|au|in|br|mx|ar|cl|live|click|link|support|help|services|security|rest|icu|cyou|buzz|vip|top|tk|ml|ga|cf|gq|sbs|cfd|lat|gov|edu';
const URL_RE = new RegExp(
  String.raw`(?:https?:\/\/|hxxps?:\/\/|www\.)[^\s<>"'\x60]+|(?<![@\w.-])(?:[\p{L}\p{N}](?:[\p{L}\p{N}-]{0,62}[\p{L}\p{N}])?\.)+(?:${TLDS})(?![\p{L}\p{N}])(?::\d{2,5})?(?:\/[^\s<>"'\x60]*)?`,
  'giu');
const TRAILING = /[).,;:!?'"’”\]>]+$/;

/** All links written in plain text (scheme URLs, www. and bare domains). */
export function findUrls(text) {
  const out = [];
  for (const m of text.matchAll(URL_RE)) {
    let raw = m[0];
    // Keep a closing bracket only if the URL also opened one.
    const unbalanced = (s) => s.endsWith(')') && (s.match(/\(/g) || []).length < (s.match(/\)/g) || []).length;
    while (TRAILING.test(raw) && (!raw.endsWith(')') || unbalanced(raw))) raw = raw.slice(0, -1);
    if (raw.length < 4) continue;
    out.push({ raw, index: m.index });
  }
  return out;
}

export function parseUrl(raw) {
  let s = raw.trim().replace(/^hxxp/i, 'http').replace(/\[\.\]/g, '.');
  if (/^(javascript|data|vbscript|file):/i.test(s)) return { scheme: s.split(':')[0].toLowerCase(), host: '', raw };
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = `http://${s}`;
  const m = s.match(/^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)([^?#]*)(\?[^#]*)?(#.*)?$/i);
  if (!m) return null;
  let authority = m[2];
  let userinfo = '';
  const at = authority.lastIndexOf('@');
  if (at >= 0) { userinfo = authority.slice(0, at); authority = authority.slice(at + 1); }
  let host = authority, port = '';
  const pm = authority.match(/^(\[[^\]]+\]|[^:]+)(?::(\d*))?$/);
  if (pm) { host = pm[1]; port = pm[2] || ''; }
  host = host.toLowerCase().replace(/\.$/, '');
  let decodedHost = host;
  try { if (/%/.test(host)) decodedHost = decodeURIComponent(host); } catch { /* keep */ }
  return { scheme: m[1].toLowerCase(), userinfo, host: decodedHost, rawHost: host, port, path: m[3] || '', query: m[4] || '', fragment: m[5] || '', raw };
}

const REDIRECT_KEYS = /^(url|u|q|redirect|redirect_uri|redirect_url|redir|r|next|dest|destination|target|to|goto|link|continue|return|returnurl|out)$/i;
function nestedTarget(query) {
  if (!query) return null;
  for (const pair of query.slice(1).split('&')) {
    const [k, v = ''] = pair.split('=');
    let val = v;
    try { val = decodeURIComponent(v.replace(/\+/g, ' ')); } catch { /* keep */ }
    if (REDIRECT_KEYS.test(k) && /^(https?:\/\/|www\.)/i.test(val)) return val;
  }
  return null;
}

/**
 * Explains one link. Each finding: { id, strength: 'strong'|'moderate'|'weak', title, detail }.
 * `shownAs` is the text the reader saw for an HTML/Markdown link, if different from the real target.
 */
export function analyzeUrl(raw, shownAs = null, depth = 0) {
  const u = parseUrl(raw);
  const findings = [];
  const add = (id, strength, title, detail) => findings.push({ id, strength, title, detail });
  if (!u) return { raw, host: '', unicodeHost: '', domain: '', findings, official: null, display: raw };
  if (['javascript', 'data', 'vbscript', 'file'].includes(u.scheme)) {
    add('url-script', 'strong', 'Link runs code instead of opening a page', `It starts with "${u.scheme}:", which real messages never use for normal links.`);
    return { raw, host: '', unicodeHost: '', domain: '', findings, official: null, display: raw };
  }
  const unicodeHost = toUnicodeHost(u.host);
  const domain = registrableDomain(u.host);
  const unicodeDomain = toUnicodeHost(domain);
  const official = isIp(u.host) ? null : officialBrandFor(domain);
  // How to name the site in explanations: never only the disguised form.
  const name = unicodeDomain === domain ? domain : `${domain} (made to look like "${unicodeDomain}")`;

  if (u.userinfo) add('url-userinfo', 'strong', 'The real address is hidden after an "@"',
    `Browsers ignore everything before "@". "${u.userinfo}@" is decoration: this link really opens ${u.host}.`);
  if (isIp(u.host)) add('url-ip', 'moderate', 'Link goes to a bare number, not a name',
    `${u.host} is a raw server address. Real companies send links with their name in them.`);
  if (/^xn--|\.xn--/i.test(u.host)) {
    const scripts = scriptsOf(unicodeDomain.split('.')[0]);
    if (scripts.length > 1) add('url-mixed-script', 'strong', 'Letters from different alphabets',
      `The name mixes ${scripts.join(' and ')} letters. It looks like "${unicodeDomain}" but is really "${domain}", a different website.`);
    else add('url-idn', 'weak', 'Uses international characters', `Shown as "${unicodeDomain}", stored as "${domain}". Often fine, sometimes used to imitate a name.`);
  }
  const imp = isIp(u.host) ? null : brandImpersonation(u.host);
  if (imp) {
    const real = imp.brand.domains[0];
    const text = {
      lookalike: `${name} is spelled to look like ${imp.brand.name}, but it is not ${real}.`,
      contains: `${name} uses the name ${imp.brand.name}, but ${imp.brand.name}'s real site is ${real}. Anyone can register a name like this.`,
      typo: `${name} is one letter away from ${imp.brand.name} (${real}).`,
      subdomain: `The address starts with "${imp.brand.name}", but what counts is the end: this link belongs to ${name}.`,
    }[imp.how];
    add(`url-brand-${imp.how}`, 'strong', `Pretends to be ${imp.brand.name}`, text);
  }
  if (!official && SHORTENERS.has(domain)) add('url-shortener', 'moderate', 'Shortened link hides the destination',
    `${domain} is a link shortener: you cannot see where it leads until you open it.`);
  const tld = domain.split('.').pop();
  if (!official && FILE_LIKE_TLDS.has(tld)) add('url-file-tld', 'moderate', `Looks like a file name, but is a website`,
    `".${tld}" is a web address ending, so ${name} is a site, not a file.`);
  else if (!official && ABUSED_TLDS.has(tld)) add('url-cheap-tld', 'weak', `Unusual address ending ".${tld}"`,
    `Cheap endings like ".${tld}" are often used for short-lived scam sites. Many honest sites use them too.`);
  const labelsBefore = u.host.split('.').length - domain.split('.').length;
  if (!isIp(u.host) && labelsBefore >= 3) add('url-deep-subdomain', 'weak', 'Very long address',
    `Long chains of words before the real name ("${u.host}") are used to push the real owner, ${name}, out of view.`);
  if (u.port && !['80', '443'].includes(u.port)) add('url-port', 'weak', 'Unusual port number', `":${u.port}" is rare in links from real companies.`);
  if (u.scheme === 'http' && /^(http:\/\/)/i.test(raw) && !official) add('url-no-https', 'weak', 'Not encrypted (http, not https)', 'Anything typed on this page could be read in transit.');
  if (/%[0-9a-f]{2}/i.test(u.rawHost)) add('url-encoded-host', 'strong', 'Address is disguised with codes', 'The server name is written with %-codes so it cannot be read.');

  const nested = nestedTarget(u.query);
  let redirect = null;
  if (nested && depth < 2) {
    redirect = analyzeUrl(nested, null, depth + 1);
    if (redirect.domain && redirect.domain !== domain) {
      add('url-redirect', redirect.findings.some((f) => f.strength === 'strong') ? 'strong' : 'moderate', 'Forwards you somewhere else',
        `This ${domain} link passes you on to ${redirect.domain}.`);
      for (const f of redirect.findings) if (f.id !== 'url-redirect') findings.push({ ...f, detail: `After the redirect: ${f.detail}` });
    }
  }

  if (shownAs) {
    const shown = findUrls(shownAs)[0];
    if (shown) {
      const s = parseUrl(shown.raw);
      const shownDomain = s ? registrableDomain(s.host) : '';
      if (shownDomain && shownDomain !== domain) add('url-text-mismatch', 'strong', 'The link text lies about where it goes',
        `You see "${shown.raw}", but clicking opens ${name}.`);
    }
  }

  return { raw, host: u.host, unicodeHost, domain, unicodeDomain, official, findings, redirect, shownAs, scheme: u.scheme, impersonates: imp ? imp.brand : redirect?.impersonates || null };
}

/** Makes a link safe to paste into a report or chat: https://evil.com -> hxxps://evil[.]com */
export function defang(text) {
  return text.replace(URL_RE, (m) => {
    const parts = m.match(/^((?:h[tx]{2}ps?:\/\/)?)([^/?#]*)([\s\S]*)$/i);
    return parts[1].replace(/^http/i, 'hxxp') + parts[2].replace(/\./g, '[.]') + parts[3];
  });
}
