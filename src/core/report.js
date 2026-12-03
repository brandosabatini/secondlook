// A plain-text report you can safely forward to an IT team, a bank or a friend:
// links are "defanged" so nobody clicks them by accident, and personal details can be masked.
import { defang } from './url.js';
import { LEVELS, STRENGTH_LABEL } from './analyze.js';

const REDACTIONS = [
  { name: 'email address', re: /[\w.+-]+@[\w-]+(\.[\w-]+)+/g, mask: '[email]' },
  { name: 'IBAN', re: /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b/g, mask: '[IBAN]' },
  { name: 'card number', re: /\b(?:\d[ -]?){12,18}\d\b/g, mask: '[card number]' },
  { name: 'phone number', re: /(?<![\w/])(?:\+|00)?\d[\d ().-]{7,}\d(?![\w/])/g, mask: '[phone]' },
];

/** Masks email addresses, IBANs, card and phone numbers. */
export function redact(text) {
  let out = text;
  const counts = {};
  for (const r of REDACTIONS) {
    out = out.replace(r.re, (m) => {
      if (r.name === 'phone number' && m.replace(/\D/g, '').length < 8) return m;
      counts[r.name] = (counts[r.name] || 0) + 1;
      return r.mask;
    });
  }
  return { text: out, counts };
}

export function buildReport(result, { redactPersonal = true } = {}) {
  const level = LEVELS[result.level];
  const clean = (s) => {
    const d = defang(s);
    return redactPersonal ? redact(d).text : d;
  };
  const lines = [];
  lines.push('SECONDLOOK REPORT (made offline, nothing was uploaded)');
  lines.push('='.repeat(54));
  lines.push(`Assessment: ${level.title} (${result.active.length} warning sign${result.active.length === 1 ? '' : 's'}, score ${result.score})`);
  if (result.playbook) lines.push(`Looks like: ${result.playbook.name}`);
  lines.push(`Note: ${level.uncertainty}`);
  if (result.isEmail) {
    const e = result.email;
    lines.push('', 'SENDER');
    lines.push(`From: ${clean(e.from.raw)}`);
    if (e.replyTo) lines.push(`Reply-To: ${clean(e.replyTo.raw)}`);
    if (e.auth) lines.push(`Checks: SPF=${e.auth.spf || '?'} DKIM=${e.auth.dkim || '?'} DMARC=${e.auth.dmarc || '?'}`);
    if (e.subject) lines.push(`Subject: ${clean(e.subject)}`);
    if (e.attachments.length) lines.push(`Attachments: ${e.attachments.map((a) => a.filename).join(', ')}`);
  }
  lines.push('', 'WARNING SIGNS');
  if (!result.active.length) lines.push('- none found');
  for (const s of result.active) lines.push(`- [${STRENGTH_LABEL[s.strength]}] ${s.title}${s.evidence ? `: "${clean(s.evidence)}"` : ''}`);
  const dismissed = result.signals.filter((s) => s.dismissed);
  if (dismissed.length) lines.push(`(Marked as expected by the reader: ${dismissed.map((s) => s.title).join('; ')})`);
  if (result.links.length) {
    lines.push('', 'LINKS (defanged, do not open)');
    for (const l of result.links) lines.push(`- ${defang(l.raw)}${l.shownAs ? `  (shown as "${clean(l.shownAs)}")` : ''}  -> owner: ${l.domain || 'unknown'}`);
  }
  lines.push('', `MESSAGE${redactPersonal ? ' (personal details masked)' : ''}`);
  lines.push(clean(result.text).split('\n').map((l) => `> ${l}`).join('\n'));
  return lines.join('\n');
}
