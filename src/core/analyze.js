// Turns a pasted message (SMS, chat, email text or a raw .eml) into an explained assessment.
import { RULES, matchRules } from './patterns.js';
import { analyzeUrl, findUrls, brandImpersonation, registrableDomain, officialBrandFor, toUnicodeHost } from './url.js';
import { looksLikeEmail, parseEmail } from './email.js';
import { BRANDS, FREE_MAIL, DANGEROUS_EXT, MACRO_EXT, ARCHIVE_EXT, WEBPAGE_EXT } from './data.js';

export const WEIGHT = { strong: 4, moderate: 2, weak: 1 };
export const STRENGTH_LABEL = { strong: 'Strong sign', moderate: 'Warning sign', weak: 'Weak sign' };

export const LEVELS = {
  low: {
    title: 'No clear warning signs',
    summary: 'Nothing here matches the usual scam patterns.',
    uncertainty: 'That is not proof it is safe: a message from a hacked account can look completely normal. If it asks for money, codes or passwords, check with the sender another way first.',
  },
  medium: {
    title: 'Take a careful look',
    summary: 'Some parts of this message are often used in scams.',
    uncertainty: 'Honest messages sometimes use these words too. Read why each one was flagged, and dismiss any you know are expected. When in doubt, check through a channel you already trust.',
  },
  high: {
    title: 'Stop and verify first',
    summary: 'Several warning signs point the same way.',
    uncertainty: 'It could still be genuine, but do not use anything in the message (links, numbers, replies) to check. Contact the person or company in a way you already trust.',
  },
};

export const PLAYBOOKS = [
  {
    id: 'family', name: 'The "Hi Mum" family scam',
    when: (a) => a.has('new-number') && (a.has('money-request') || a.has('payment-untraceable') || a.has('payment-change')),
    how: 'A stranger poses as your child or friend on a "new number", builds a little trust, then asks for an urgent payment to an account in someone else\'s name. They avoid calls because their voice would give them away.',
  },
  {
    id: 'ceo', name: 'Boss or invoice fraud',
    when: (a) => (a.has('authority') || a.has('sender-official-name-free-mail') || a.has('sender-name-mismatch') || a.has('sender-brand-name')) && (a.has('payment-untraceable') || a.has('payment-change')),
    how: 'Someone poses as a manager or supplier and asks for gift cards or a payment to "new" bank details, often in a hurry and in secret. It relies on people not wanting to question a boss.',
  },
  {
    id: 'tech-support', name: 'Fake tech support',
    when: (a) => a.has('remote-access') && (a.has('callback') || a.has('threat') || a.has('authority') || a.has('urgency')),
    how: 'A fake "security alert" scares you into calling or installing a remote-access app. Once connected, the "technician" opens your bank or asks for payment to "fix" a problem that never existed.',
  },
  {
    id: 'otp-theft', name: 'Code theft (account takeover)',
    when: (a) => a.has('otp-request'),
    how: 'The scammer starts a login or password reset on YOUR account, which makes the real service text you a code. Then they ask you for it with a story ("sent by mistake", "to verify you"). The code is the key to your account.',
  },
  {
    id: 'delivery', name: 'Parcel fee scam',
    when: (a) => a.has('delivery') && a.has('money-request'),
    how: 'A text says a parcel is held until you pay a tiny fee. The fee is real money, but the real prize is the card details you type into the fake payment page.',
  },
  {
    id: 'account', name: 'Fake account warning (password phishing)',
    when: (a) => a.has('credential-request') && (a.has('threat') || a.has('urgency')) && a.linkCount > 0,
    how: 'A message says your account has a problem and links to a copy of the real login page. Whatever you type there goes to the scammer, who then logs in as you.',
  },
  {
    id: 'prize', name: 'Prize or refund bait',
    when: (a) => a.has('reward') && (a.has('money-request') || a.has('credential-request') || a.linkCount > 0),
    how: 'An unexpected win or refund needs "one small step": a fee, your card details or a login. The prize does not exist.',
  },
];

const BRAND_KEYS = BRANDS.flatMap((b) => [b.name.toLowerCase(), ...b.keys].map((k) => ({ k, b })));
const OFFICIAL_WORDS = /\b(support|service|services|security|helpdesk|help desk|it|admin|administrator|team|department|billing|accounts|bank|ceo|director|manager|hr|payroll|customer care|notification|alert|assistenza|servizio|sicurezza|soporte|servicio|seguridad|banca|banco)\b/i;

function extOf(name) { const m = name.toLowerCase().match(/\.([a-z0-9]{1,6})$/); return m ? m[1] : ''; }

function senderSignals(email, add) {
  const { from, replyTo, returnPath, auth } = email;
  const fromDomain = registrableDomain(from.domain || '');
  if (from.domain) {
    const imp = brandImpersonation(from.domain);
    if (imp) add({ key: 'sender-lookalike', id: 'sender-lookalike', group: 'sender', strength: 'strong', title: `Sender address imitates ${imp.brand.name}`,
      detail: `The email comes from "${toUnicodeHost(from.domain)}", not from ${imp.brand.name}'s real address (${imp.brand.domains[0]}).`, evidence: from.raw });
  }
  const nameEmail = from.name.match(/[^\s<>"()]+@[^\s<>"()]+/);
  if (nameEmail && registrableDomain(nameEmail[0].split('@').pop().toLowerCase()) !== fromDomain) {
    add({ key: 'sender-name-mismatch', id: 'sender-name-mismatch', group: 'sender', strength: 'strong', title: 'The sender name shows a different address',
      detail: `Your inbox shows "${nameEmail[0]}", but the real sender is ${from.address}.`, evidence: from.raw });
  }
  const lowerName = from.name.toLowerCase();
  const named = BRAND_KEYS.find(({ k }) => new RegExp(`(^|[^a-z])${k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}([^a-z]|$)`).test(lowerName));
  if (named && !named.b.domains.includes(fromDomain) && !nameEmail) {
    add({ key: 'sender-brand-name', id: 'sender-brand-name', group: 'sender', strength: FREE_MAIL.has(fromDomain) ? 'strong' : 'moderate', title: `Name says ${named.b.name}, address does not`,
      detail: `Anyone can set their display name to "${from.name}". The address behind it is ${from.address}, which does not belong to ${named.b.name}.`, evidence: from.raw });
  } else if (FREE_MAIL.has(fromDomain) && OFFICIAL_WORDS.test(from.name)) {
    add({ key: 'sender-official-name-free-mail', id: 'sender-official-name-free-mail', group: 'sender', strength: 'moderate', title: 'Official-sounding name, personal email account',
      detail: `"${from.name}" writes from a free ${fromDomain} address that anyone can create in a minute.`, evidence: from.raw });
  }
  if (replyTo?.domain && registrableDomain(replyTo.domain) !== fromDomain) {
    add({ key: 'sender-reply-to', id: 'sender-reply-to', group: 'sender', strength: 'moderate', title: 'Replies go to someone else',
      detail: `If you press Reply, your answer goes to ${replyTo.address}, not to ${from.address}.`, evidence: replyTo.raw });
  }
  if (returnPath?.domain && registrableDomain(returnPath.domain) !== fromDomain && !(auth && auth.dmarc === 'pass')) {
    add({ key: 'sender-return-path', id: 'sender-return-path', group: 'sender', strength: 'weak', title: 'Sent through a different server',
      detail: `The technical sender is ${returnPath.domain}. Mailing services do this legitimately, so on its own this means little.`, evidence: returnPath.raw });
  }
  if (auth) {
    const bad = (v) => v === 'fail' || v === 'permerror';
    if (bad(auth.dmarc)) add({ key: 'auth-dmarc', id: 'auth-dmarc', group: 'sender', strength: 'strong', title: `${from.domain || 'The sender'}'s own security check failed (DMARC)`,
      detail: 'The domain owner publishes a rule saying which servers may send its mail. This email broke that rule, so the "From" address is probably forged.', evidence: `dmarc=${auth.dmarc}` });
    if (bad(auth.spf)) add({ key: 'auth-spf', id: 'auth-spf', group: 'sender', strength: 'moderate', title: 'Sent from a server the domain does not allow (SPF)',
      detail: 'The server that delivered this email is not on the sender domain\'s list of allowed servers.', evidence: `spf=${auth.spf}` });
    else if (auth.spf === 'softfail') add({ key: 'auth-spf', id: 'auth-spf', group: 'sender', strength: 'weak', title: 'Sending server not fully trusted (SPF softfail)',
      detail: 'The domain says this server is "probably not" allowed to send its mail.', evidence: 'spf=softfail' });
    if (bad(auth.dkim)) add({ key: 'auth-dkim', id: 'auth-dkim', group: 'sender', strength: 'moderate', title: 'Digital signature does not match (DKIM)',
      detail: 'The email was changed after it was signed, or the signature is fake.', evidence: `dkim=${auth.dkim}` });
  }
}

function attachmentSignals(email, add, hasPasswordHint) {
  for (const a of email.attachments) {
    const ext = extOf(a.filename);
    const inner = extOf(a.filename.replace(/\.[a-z0-9]{1,6}$/i, ''));
    const k = `attachment:${a.filename}`;
    if (DANGEROUS_EXT.has(ext) && inner && ['pdf', 'doc', 'docx', 'xls', 'xlsx', 'jpg', 'jpeg', 'png', 'txt', 'mp3', 'mp4'].includes(inner)) {
      add({ key: k, id: 'attachment-double-ext', group: 'attachment', strength: 'strong', title: 'Attachment disguised as a document',
        detail: `"${a.filename}" looks like a .${inner} file but is really a .${ext} program.`, evidence: a.filename });
    } else if (DANGEROUS_EXT.has(ext)) {
      add({ key: k, id: 'attachment-dangerous', group: 'attachment', strength: 'strong', title: 'Attachment can run programs',
        detail: `".${ext}" files can install software or take over the computer when opened.`, evidence: a.filename });
    } else if (MACRO_EXT.has(ext)) {
      add({ key: k, id: 'attachment-macro', group: 'attachment', strength: 'moderate', title: 'Office file with macros',
        detail: `".${ext}" files can contain macros (small programs). Do not click "Enable content".`, evidence: a.filename });
    } else if (WEBPAGE_EXT.has(ext)) {
      add({ key: k, id: 'attachment-html', group: 'attachment', strength: 'moderate', title: 'Attached web page',
        detail: 'An attached web page can show a fake login screen on your own computer, where link checks do not reach it.', evidence: a.filename });
    } else if (ARCHIVE_EXT.has(ext)) {
      add({ key: k, id: 'attachment-archive', group: 'attachment', strength: hasPasswordHint ? 'moderate' : 'weak', title: hasPasswordHint ? 'Locked archive attached' : 'Compressed file attached',
        detail: hasPasswordHint ? 'A password-protected archive cannot be scanned by antivirus, which is why malware is sent this way.' : 'Archives can hide other file types inside. Check with the sender if you did not expect it.', evidence: a.filename });
    }
  }
}

const MD_LINK = /\[([^\]\n]{1,200})\]\(([^)\s]+)\)/g;

/**
 * @param {string} input  The pasted message or raw email.
 * @param {{ dismissed?: Iterable<string> }} options  Signal keys the user marked as expected.
 */
export function analyze(input, options = {}) {
  const dismissed = new Set(options.dismissed || []);
  const isEmail = looksLikeEmail(input);
  const email = isEmail ? parseEmail(input) : null;
  const text = isEmail ? (email.subject ? `${email.subject}\n\n${email.body}` : email.body) : input;

  const all = [];
  const add = (s) => { if (!all.some((x) => x.key === s.key)) all.push({ spans: [], ...s }); };

  // 1. Persuasion techniques in the words (not inside web addresses: "verifica-conto.top" is a link, not a request).
  const urlSpans = findUrls(text).map((u) => [u.index, u.index + u.raw.length]);
  const hits = matchRules(text).filter((h) => !urlSpans.some(([a, b]) => h.index >= a && h.index < b));
  for (const rule of RULES) {
    const mine = hits.filter((h) => h.rule === rule);
    if (!mine.length) continue;
    add({ key: `rule:${rule.id}`, id: rule.id, group: 'message', strength: rule.strength, title: rule.label, detail: rule.why,
      evidence: [...new Set(mine.map((h) => h.text.trim()))].slice(0, 3).join(' · '), spans: mine.map((h) => ({ index: h.index, length: h.length })) });
  }

  // 2. Links: HTML anchors and Markdown links (with the text you see), then plain-text links.
  const anchors = isEmail ? [...email.links] : [];
  for (const m of text.matchAll(MD_LINK)) anchors.push({ href: m[2], text: m[1], index: m.index, length: m[0].length });
  const seen = new Set();
  const links = [];
  for (const a of anchors) {
    if (seen.has(`${a.href}|${a.text}`)) continue;
    seen.add(`${a.href}|${a.text}`);
    links.push({ ...analyzeUrl(a.href, a.text), index: a.index });
  }
  const shownTexts = anchors.map((a) => a.text);
  for (const u of findUrls(text)) {
    if (links.some((l) => l.raw === u.raw) || shownTexts.some((t) => t.includes(u.raw))) continue;
    if (anchors.some((a) => a.index !== undefined && u.index >= a.index && u.index < a.index + a.length)) continue;
    links.push({ ...analyzeUrl(u.raw), index: u.index, length: u.raw.length });
  }
  links.forEach((l, i) => {
    for (const f of l.findings) {
      add({ key: `link:${f.id}:${l.domain || l.raw}`, id: f.id, group: 'link', strength: f.strength, title: f.title, detail: f.detail,
        evidence: l.raw, linkIndex: i, spans: l.length ? [{ index: l.index, length: l.length }] : [] });
    }
  });

  // 3. Sender and attachments (raw emails only).
  if (email) {
    senderSignals(email, add);
    attachmentSignals(email, add, all.some((s) => s.id === 'attachment-password'));
  }

  const active = all.filter((s) => !dismissed.has(s.key));
  const ids = new Set(active.map((s) => s.id));
  const facts = { has: (id) => ids.has(id), linkCount: links.length };
  const playbook = PLAYBOOKS.find((p) => p.when(facts)) || null;
  const strong = active.filter((s) => s.strength === 'strong').length;
  const score = active.reduce((n, s) => n + WEIGHT[s.strength], 0) + (playbook ? 3 : 0);
  const level = score >= 8 || playbook ? 'high' : score >= 3 || strong >= 1 ? 'medium' : 'low';

  // Reassuring facts, with their own limits spelled out.
  const good = [];
  if (!links.length && !(email && email.attachments.length)) good.push('No links or attachments to open.');
  const officialLinks = links.filter((l) => l.official && !l.findings.length);
  if (links.length && officialLinks.length === links.length) good.push(`Every link goes to the real ${[...new Set(officialLinks.map((l) => l.official.name))].join(', ')} website.`);
  if (email?.auth && email.auth.dmarc === 'pass' && officialBrandFor(registrableDomain(email.from.domain))) good.push(`The sender address really is ${email.from.domain} (it passed DMARC).`);
  else if (email?.auth && email.auth.dmarc === 'pass') good.push(`The email really came from ${email.from.domain} (DMARC passed). That proves who sent it, not that they are honest.`);
  if (!ids.has('urgency') && !ids.has('threat')) good.push('No pressure to act fast.');
  if (!['money-request', 'payment-untraceable', 'payment-change', 'otp-request', 'credential-request'].some((i) => ids.has(i))) good.push('Does not ask for money, codes or passwords.');

  return {
    input, isEmail, email, text,
    signals: all.map((s) => ({ ...s, dismissed: dismissed.has(s.key) })),
    active, links, playbook, score, level, strong,
    good: level === 'high' ? [] : good,
    advice: buildAdvice(ids, playbook, level, links, email),
  };
}

function buildAdvice(ids, playbook, level, links, email) {
  const now = [];
  const has = (...x) => x.some((i) => ids.has(i));
  const brand = links.find((l) => l.impersonates)?.impersonates;
  if (level !== 'low') now.push({ title: 'Pause', text: 'Do not click, reply, call back or pay from this message yet. Nothing bad happens if you wait ten minutes.' });
  if (has('otp-request')) now.push({ title: 'Never pass on a code', text: 'Codes sent to your phone are only for you. No company, friend or "support" agent needs them. Ignore the request.' });
  if (has('new-number')) now.push({ title: 'Call the number you already have', text: 'Phone or message the person on their old, saved number, or ask a question only they could answer.' });
  if (has('payment-change', 'payment-untraceable') || playbook?.id === 'ceo') now.push({ title: 'Confirm payments by voice', text: 'Call the person or supplier on a number from your own records (company directory, earlier invoice), not from this message. Bank detail changes always need a second check.' });
  if (has('remote-access')) now.push({ title: 'Do not install anything', text: 'Never install remote-access apps because a message or caller asks you to.' });
  if (has('callback')) now.push({ title: 'Find the number yourself', text: 'Use the number on the back of your card, on your bill or on the official website, not the one in the message.' });
  if (links.some((l) => l.findings.length) || has('credential-request', 'url-text-mismatch')) {
    const real = brand ? ` (for example ${brand.domains[0]} for ${brand.name})` : '';
    now.push({ title: 'Go there yourself', text: `If you think the account or delivery really has a problem, open the official app or type the address you already know${real}.` });
  }
  if (email?.attachments.length && has('attachment-double-ext', 'attachment-dangerous', 'attachment-macro', 'attachment-html', 'attachment-archive')) now.push({ title: 'Leave the attachment closed', text: 'Ask the sender through another channel whether they really sent it.' });
  if (level === 'low') now.push({ title: 'Still, trust your gut', text: 'If the message asks for money, codes or passwords, check with the sender another way, even if it looks normal.' });
  now.push({ title: 'Report it', text: 'At work, send the report from the Report tab to your IT or security team. Otherwise use your national service, for example: forward scam texts to 7726 (UK), call INCIBE on 017 (Spain), or report to the Polizia Postale (Italy).' });

  const already = [
    { title: 'If you clicked a link', text: 'Close the page. If you typed a password, change it on the real site now and turn on two-step verification.' },
    { title: 'If you paid or gave card details', text: 'Call your bank on the number on your card straight away. The sooner they know, the more they can stop.' },
    { title: 'If you shared a code or installed an app', text: 'Change the password of that account, log out other devices, uninstall the app, and ask your IT team or someone you trust to check the device.' },
  ];
  return { now, already };
}
