// A small, defensive reader for raw emails (.eml / "Show original").
// Handles header folding, RFC 2047 encoded words, multipart MIME, base64 and quoted-printable.
// It never executes or loads anything: HTML is reduced to text and a list of links.

const decoder = (charset) => {
  try { return new TextDecoder(charset || 'utf-8', { fatal: false }); } catch { return new TextDecoder('utf-8'); }
};
function bytesFromBinaryString(s) {
  const b = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) b[i] = s.charCodeAt(i) & 0xff;
  return b;
}
function base64ToBytes(s) {
  const clean = s.replace(/[^A-Za-z0-9+/=_-]/g, '').replace(/-/g, '+').replace(/_/g, '/');
  try { return bytesFromBinaryString(atob(clean)); } catch { return new Uint8Array(); }
}
function qpToBytes(s, header = false) {
  if (header) s = s.replace(/_/g, ' ');
  s = s.replace(/=\r?\n/g, '');
  const out = [];
  for (let i = 0; i < s.length; i++) {
    if (s[i] === '=' && /^[0-9A-F]{2}$/i.test(s.slice(i + 1, i + 3))) { out.push(parseInt(s.slice(i + 1, i + 3), 16)); i += 2; }
    else {
      const code = s.codePointAt(i);
      if (code > 127) { for (const byte of new TextEncoder().encode(String.fromCodePoint(code))) out.push(byte); if (code > 0xffff) i++; }
      else out.push(code);
    }
  }
  return new Uint8Array(out);
}

/** =?utf-8?B?...?= and =?utf-8?Q?...?= words in headers. */
export function decodeWords(value) {
  return value
    .replace(/(=\?[^?]+\?[BQ]\?[^?]*\?=)\s+(?==\?)/gi, '$1')
    .replace(/=\?([^?]+)\?([BQ])\?([^?]*)\?=/gi, (_, cs, enc, data) =>
      decoder(cs.split('*')[0]).decode(enc.toUpperCase() === 'B' ? base64ToBytes(data) : qpToBytes(data, true)));
}

/** Does the pasted text look like a raw email (headers, blank line, body)? */
export function looksLikeEmail(text) {
  const head = text.replace(/^\s+/, '').split(/\r?\n\r?\n/)[0];
  const names = head.split(/\r?\n/).filter((l) => /^[A-Za-z][A-Za-z0-9-]*:\s?/.test(l)).map((l) => l.split(':')[0].toLowerCase());
  return names.includes('from') && names.length >= 2;
}

export function parseHeaders(block) {
  const headers = [];
  for (const line of block.split(/\r?\n/)) {
    if (/^[ \t]/.test(line) && headers.length) headers[headers.length - 1].value += ` ${line.trim()}`;
    else {
      const i = line.indexOf(':');
      if (i > 0) headers.push({ name: line.slice(0, i).trim().toLowerCase(), value: line.slice(i + 1).trim() });
    }
  }
  return headers;
}
const get = (headers, name) => headers.find((h) => h.name === name)?.value ?? '';
const getAll = (headers, name) => headers.filter((h) => h.name === name).map((h) => h.value);

function params(value) {
  const out = { value: value.split(';')[0].trim().toLowerCase() };
  for (const m of value.matchAll(/;\s*([\w*-]+)\s*=\s*("([^"]*)"|[^;\s]+)/g)) out[m[1].toLowerCase().replace(/\*$/, '')] = m[3] ?? m[2];
  return out;
}

/** "Name" <user@example.com> -> { name, address, domain } */
export function parseAddress(value) {
  const v = decodeWords(value || '').trim();
  let name = '', address = '';
  const m = v.match(/^(.*?)<([^>]+)>\s*$/);
  if (m) { name = m[1].trim().replace(/^"|"$/g, '').trim(); address = m[2].trim(); }
  else { address = (v.match(/[^\s<>"]+@[^\s<>"]+/) || [''])[0]; name = v.replace(address, '').replace(/[()"]/g, '').trim(); }
  address = address.toLowerCase();
  return { name, address, domain: address.includes('@') ? address.split('@').pop() : '', raw: v };
}

function decodeBody(body, headers) {
  const cte = get(headers, 'content-transfer-encoding').toLowerCase();
  const charset = params(get(headers, 'content-type')).charset;
  if (cte === 'base64') return decoder(charset).decode(base64ToBytes(body));
  if (cte === 'quoted-printable') return decoder(charset).decode(qpToBytes(body));
  return body;
}

function walk(raw, out, depth = 0) {
  const split = raw.search(/\r?\n\r?\n/);
  const headBlock = split < 0 ? raw : raw.slice(0, split);
  const body = split < 0 ? '' : raw.slice(split).replace(/^\r?\n\r?\n/, '');
  const headers = parseHeaders(headBlock);
  const ct = params(get(headers, 'content-type') || 'text/plain');
  const disp = params(get(headers, 'content-disposition'));
  const filename = decodeWords(disp.filename || ct.name || '');
  if (ct.value.startsWith('multipart/') && ct.boundary && depth < 8) {
    const parts = body.split(new RegExp(`^--${ct.boundary.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?:--)?\\s*$`, 'm'));
    for (const p of parts.slice(1)) if (p.trim()) walk(p.replace(/^\r?\n/, ''), out, depth + 1);
    return headers;
  }
  if (filename || disp.value === 'attachment') {
    out.attachments.push({ filename: filename || '(no name)', type: ct.value });
    return headers;
  }
  if (ct.value === 'text/html') out.html.push(decodeBody(body, headers));
  else if (ct.value.startsWith('text/') || !ct.value) out.text.push(decodeBody(body, headers));
  else if (ct.value === 'message/rfc822') walk(body, out, depth + 1);
  return headers;
}

const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', '#39': "'" };
export function decodeEntities(s) {
  return s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+\d*);/gi, (m, e) => {
    if (e[0] === '#') { const n = e[1].toLowerCase() === 'x' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10); return n > 0 && n < 0x110000 ? String.fromCodePoint(n) : m; }
    return ENTITIES[e.toLowerCase()] ?? m;
  });
}

/** Links in HTML, with the text the reader actually sees. */
export function htmlLinks(html) {
  const links = [];
  const clean = html.replace(/<!--[\s\S]*?-->/g, '');
  for (const m of clean.matchAll(/<a\b([^>]*)>([\s\S]*?)<\/a\s*>/gi)) {
    const href = m[1].match(/\bhref\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))/i);
    if (!href) continue;
    const target = decodeEntities((href[2] ?? href[3] ?? href[4] ?? '').trim());
    if (!target || /^(mailto:|tel:|#)/i.test(target)) continue;
    const text = htmlToText(m[2]).replace(/\s+/g, ' ').trim();
    links.push({ href: target, text });
  }
  return links;
}

export function htmlToText(html) {
  return decodeEntities(html
    .replace(/<(script|style|head|title)\b[\s\S]*?<\/\1\s*>/gi, ' ')
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(p|div|li|tr|h[1-6]|table|blockquote)\s*>/gi, '\n')
    .replace(/<[^>]*>/g, ''))
    .replace(/[ \t ]+/g, ' ')
    .replace(/ *\n */g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

/** Parses a raw email into what SecondLook needs. */
export function parseEmail(raw) {
  const out = { text: [], html: [], attachments: [] };
  const headers = walk(raw.replace(/^\s+/, ''), out);
  const from = parseAddress(get(headers, 'from'));
  const replyTo = get(headers, 'reply-to') ? parseAddress(get(headers, 'reply-to')) : null;
  const returnPath = get(headers, 'return-path') ? parseAddress(get(headers, 'return-path')) : null;
  const auth = getAll(headers, 'authentication-results').join('; ');
  const result = (k) => (auth.match(new RegExp(`\\b${k}\\s*=\\s*([a-z]+)`, 'i')) || [])[1]?.toLowerCase() || null;
  const htmlText = out.html.map(htmlToText).join('\n\n');
  const body = out.text.length ? out.text.join('\n\n').trim() : htmlText;
  return {
    subject: decodeWords(get(headers, 'subject')),
    from, replyTo, returnPath,
    to: decodeWords(get(headers, 'to')),
    date: get(headers, 'date'),
    auth: auth ? { spf: result('spf'), dkim: result('dkim'), dmarc: result('dmarc') } : null,
    body,
    links: out.html.flatMap(htmlLinks),
    attachments: out.attachments,
    headerCount: headers.length,
  };
}
