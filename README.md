# SecondLook

**A calm second opinion on suspicious messages, before you click, pay or reply.**

Paste a text message, a chat message or a whole email. SecondLook explains in plain words which persuasion tricks it uses, X-rays every link and the real sender, names the scam if it recognises it, and tells you the safe next step. It runs entirely in your browser, works offline, and never opens a link.

![SecondLook explaining a parcel-fee scam text](docs/screenshots/01-parcel-text.png)

## Try it (no install, no server)

1. Download [`dist/secondlook.html`](dist/secondlook.html) (on GitHub: open it, then **Download raw file**).
2. Double-click it. It opens in your browser and works offline.
3. Pick an example from the **Example** menu, or paste your own message.

From source:

```bash
git clone https://github.com/brandosabatini/secondlook && cd secondlook
npm start            # http://127.0.0.1:4173 (no dependencies needed to run)
```

## Who it helps, and how

| Person | Situation | Safer outcome |
| --- | --- | --- |
| A parent | "Hi Mum, this is my new number, can you send £640?" | Sees *The "Hi Mum" family scam*, is told to call the old number first |
| An accounts assistant | "CEO" emails from Gmail asking for gift cards, "keep this between us" | Sees *Boss or invoice fraud*, confirms by phone, forwards a defanged report to IT |
| A student | Text about a £1.99 customs fee with a link | Learns the link belongs to `dhl-redelivery-uk.top`, not DHL, and opens the real app instead |
| Anyone | A security alert email with a perfect-looking `paypal.com` link | Sees that the link is `xn--pypal-4ve.com`, with the Cyrillic "а" highlighted |

## What it checks

- **The words (English, Italian, Spanish):** 19 persuasion techniques: urgency, threats, requests for one-time codes, logins, money, gift cards or crypto, changed bank details, secrecy, excuses not to talk on the phone, "new number", moving to WhatsApp, remote-access apps, QR codes, prizes and more. Spelling and grammar are deliberately *not* used: AI now writes fluent scams.
- **The links:** the real owner of each address, look-alike spellings (`paypa1`, `rnicrosoft`), letters from other alphabets (punycode decoded and highlighted), brand names glued to other domains, text that shows one address but links to another, `user@host` tricks, shorteners, redirects, IP addresses, `.zip` style endings and more. Links are read as text and never opened.
- **The sender (raw emails):** SPF, DKIM and DMARC results, display names that claim a brand or show a different address, official-sounding names on free webmail, a Reply-To that goes elsewhere.
- **Attachments:** programs, documents with a double extension (`invoice.pdf.exe`), macro files, attached web pages, password-protected archives.
- **Scam patterns:** when signals combine into a known recipe (parcel fee, "Hi Mum", boss fraud, fake tech support, code theft, fake account warning, prize bait), it names it and explains how that scam works.

## Designed to be trusted

- **No data leaves your device.** No server, no account, no analytics, no storage. A Content-Security-Policy with `connect-src 'none'` blocks every network request, and a test checks that the page makes none.
- **Explains instead of alarming.** Every warning says what was found, where (highlighted in the message), and why it matters.
- **Honest about uncertainty.** It never says "safe". The lowest result is "No clear warning signs", always followed by what it cannot know (for example, a hacked real account).
- **You stay in control.** Any warning can be marked "I know this is expected", which recalculates the result and can be undone.
- **Safe to share.** The report tab produces a plain-text summary with defanged links (`hxxps://example[.]com`) and masked emails, phone, card and IBAN numbers, ready for an IT team or a bank.
- **Hostile input stays inert.** Message content is only ever inserted as text. Tests feed it `<script>`, `onerror` and `javascript:` payloads.

## Command line, for helpdesks

```bash
npx secondlook message.eml            # human-readable
npx secondlook --json message.eml     # for scripts and SOAR tools (links defanged)
npx secondlook --report message.eml   # the same report as the web app
cat message.txt | npx secondlook -    # from standard input
```

Exit codes: `0` no clear warning signs, `1` take a careful look, `2` stop and verify.

## Limitations

- It reads the message, not the internet: it cannot see where a link finally leads, whether a site is new, or who answers a phone number.
- A scam with none of the usual signs (for example, from a hacked friend's real account) can get "No clear warning signs".
- Pattern rules cover English, Italian and Spanish only, and the brand list holds ~40 commonly imitated organisations.
- Sender checks need the full original email; a forwarded or pasted body only gets the text and link checks.
- The domain logic uses a short list of two-part suffixes, not the full Public Suffix List.

## Development

```bash
npm install
npm test              # 38 unit tests (node:test)
npm run test:e2e      # 16 Playwright tests: desktop, phone, single file, axe accessibility (light and dark)
npm run build         # rebuilds dist/secondlook.html
npm run screenshots   # regenerates docs/screenshots
```

Code layout: `src/core/` is a pure analysis engine shared by the web app and the CLI (`patterns.js` persuasion rules, `url.js` link X-ray and punycode decoder, `email.js` MIME parser, `analyze.js` scoring, scam patterns and advice, `report.js` defang and redaction). `src/ui/app.js` is the interface.

## Credits

- Built by Brando Marzio Sabatini for SafeSpace Hacks 2026, with AI assistance from Claude Code (Anthropic) for code, tests and documentation.
- Test tools only: Playwright (Apache-2.0), axe-core (MPL-2.0), esbuild (MIT). The app itself has no runtime dependencies.
- All example messages, names, numbers and addresses are synthetic. Brand names are used only to show impersonation and belong to their owners.

MIT licensed.
