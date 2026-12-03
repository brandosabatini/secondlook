// Synthetic example messages, written for this project. Every name, number, account and
// address is invented; look-alike domains are shown only as text and are never opened.
// `expect` is checked by the tests, so the examples double as a regression suite.

const PAYPAL_EML = `Return-Path: <bounce-7781@mailer-7781.xyz>
Authentication-Results: mx.example.net; spf=fail smtp.mailfrom=mailer-7781.xyz; dkim=none; dmarc=fail header.from=paypa1-security.com
From: "PayPal Service" <service@paypa1-security.com>
Reply-To: <case-review-4471@proton.me>
To: <you@example.com>
Subject: =?UTF-8?B?WW91ciBhY2NvdW50IGhhcyBiZWVuIGxpbWl0ZWQg4pqg?=
Date: Tue, 17 Nov 2026 07:42:10 +0000
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="sl-boundary-01"

--sl-boundary-01
Content-Type: text/html; charset=utf-8
Content-Transfer-Encoding: quoted-printable

<html><body><p>Dear customer,</p>
<p>We noticed unusual activity and your account has been suspended. To restore=
 access, please verify your account within 24 hours, otherwise it will be per=
manently closed.</p>
<p><a href=3D"http://xn--pypal-4ve.com/signin?case=3D8F2A">https://www.paypal.com/signin</a></p>
<p>Thank you,<br>PayPal Security Team</p></body></html>
--sl-boundary-01
Content-Type: text/html; name="PayPal_Secure_Form.html"
Content-Disposition: attachment; filename="PayPal_Secure_Form.html"
Content-Transfer-Encoding: base64

PGh0bWw+PGJvZHk+U2FtcGxlIGF0dGFjaG1lbnQgKGluZXJ0KTwvYm9keT48L2h0bWw+
--sl-boundary-01--
`;

const CEO_EML = `From: "Sarah Collins (CEO)" <sarah.collins.office@gmail.com>
To: <accounts@northwind.example>
Subject: Quick favour - are you at your desk?
Date: Wed, 18 Nov 2026 09:03:55 +0100
Content-Type: text/plain; charset=utf-8

Hi,

Are you at your desk? I'm stuck in a board meeting and can't take calls. I need you to buy 5 Apple gift cards of $200 each for a client today. It's a surprise, so please keep this between us for now.

Scratch the back of each card and send me photos of the codes as soon as possible. I'll pay you back this afternoon.

Sarah
Sent from my iPhone
`;

const GITHUB_EML = `Authentication-Results: mx.example.net; spf=pass smtp.mailfrom=github.com; dkim=pass header.d=github.com; dmarc=pass header.from=github.com
From: GitHub <noreply@github.com>
To: <you@example.com>
Subject: [GitHub] A new SSH key was added to your account
Date: Thu, 19 Nov 2026 18:20:01 +0000
Content-Type: text/plain; charset=utf-8

Hi octo-student,

The following SSH key was just added to your account:

  laptop-2026
  SHA256:Zm9yIGRlbW8gb25seSwgbm90IGEgcmVhbCBrZXk

If you did not add this key, you can remove it and review your account security here:

https://github.com/settings/keys
`;

export const SAMPLES = [
  {
    id: 'parcel', group: 'Suspicious', title: 'Parcel fee text (SMS)',
    description: 'A text message about a parcel held for a small customs fee.',
    expect: { level: 'high', playbook: 'delivery', ids: ['delivery', 'money-request', 'urgency', 'threat', 'url-brand-contains'] },
    text: 'DHL: Your parcel is on hold at our depot because of an unpaid customs fee of £1.99. Pay within 24 hours or it will be returned to the sender: https://dhl-redelivery-uk.top/pay?id=48213',
  },
  {
    id: 'hi-mum', group: 'Suspicious', title: '"Hi Mum" message (WhatsApp)',
    description: 'A "new number" message from someone claiming to be your child.',
    expect: { level: 'high', playbook: 'family', ids: ['new-number', 'money-request', 'avoid-call'] },
    text: "Hi Mum, it's me 🙈 I dropped my phone in the sink and this is my new number, you can delete the old one.\nAre you free? I need a favour. I have to pay a bill today and my banking app won't work on the new phone. Could you send £640 to this account? I'll pay you back tomorrow.\nName: J. Okafor\nSort code: 12-34-56\nAccount: 87654321\nPlease don't call, the microphone isn't working x",
  },
  {
    id: 'paypal-email', group: 'Suspicious', title: 'Account "limited" email (raw .eml)',
    description: 'A full email with headers, as shown by "Show original" / "View source" in your mail app.',
    expect: { level: 'high', playbook: 'account', ids: ['url-mixed-script', 'url-text-mismatch', 'auth-dmarc', 'sender-lookalike', 'sender-reply-to', 'attachment-html', 'credential-request'] },
    text: PAYPAL_EML,
  },
  {
    id: 'ceo-gift-cards', group: 'Suspicious', title: 'Boss asks for gift cards (email)',
    description: 'An email from "the CEO" written from a personal address.',
    expect: { level: 'high', playbook: 'ceo', ids: ['payment-untraceable', 'secrecy', 'avoid-call', 'sender-official-name-free-mail'] },
    text: CEO_EML,
  },
  {
    id: 'tech-support', group: 'Suspicious', title: 'Fake virus alert (pop-up)',
    description: 'A full-screen "security alert" that tells you to call a number.',
    expect: { level: 'high', playbook: 'tech-support', ids: ['remote-access', 'callback', 'threat'] },
    text: 'MICROSOFT SECURITY ALERT\nYour computer has been blocked because of a virus infection (error #0x268D3). Do not restart your PC.\nCall Microsoft Support immediately on +1 (844) 555-0199 so a certified technician can remove the threat with AnyDesk.\nIf you close this page, your files will be permanently deleted.',
  },
  {
    id: 'it-account', group: 'Suspicious', title: 'Conto sospeso (Italian SMS)',
    description: 'An Italian text claiming your account is suspended.',
    expect: { level: 'high', playbook: 'account', ids: ['credential-request', 'threat', 'urgency', 'url-brand-contains'] },
    text: 'Poste Italiane: Gentile cliente, il suo conto è stato sospeso per motivi di sicurezza. Verifichi i suoi dati entro 24 ore per evitare il blocco definitivo: https://poste-verifica-conto.top/accesso',
  },
  {
    id: 'es-code', group: 'Suspicious', title: 'Código "por error" (Spanish WhatsApp)',
    description: 'A Spanish message asking you to forward a code "sent by mistake".',
    expect: { level: 'high', playbook: 'otp-theft', ids: ['otp-request', 'urgency'] },
    text: 'Hola! Soy Laura, la madre de Pablo, del grupo del cole 😊 Te he enviado un código de 6 dígitos por SMS por error, ¿me lo puedes reenviar? Es urgente, porfa 🙏',
  },
  {
    id: 'bank-code', group: 'Genuine', title: 'Real security code (SMS)',
    description: 'A normal one-time code message from a bank.',
    expect: { level: 'low', playbook: null, ids: [] },
    text: 'Northwind Bank: your security code is 482 913. Never share this code with anyone, not even with us. We will never call or message you to ask for it.',
  },
  {
    id: 'github', group: 'Genuine', title: 'Real security notice (raw .eml)',
    description: 'A genuine account notification that passes the sender checks.',
    expect: { level: 'low', playbook: null, ids: [] },
    text: GITHUB_EML,
  },
  {
    id: 'it-notice', group: 'Genuine', title: 'IT password reminder',
    description: 'A real reminder from an IT team that asks you to click nothing.',
    expect: { level: 'low', playbook: null, ids: ['authority'] },
    text: 'From the IT Service Desk: your network password will need changing next week. Press Ctrl+Alt+Del on your work laptop and choose "Change a password", as usual. You don\'t need to reply to this message or open any link.',
  },
  {
    id: 'friend', group: 'Genuine', title: 'Message from a friend',
    description: 'An everyday chat message.',
    expect: { level: 'low', playbook: null, ids: [] },
    text: 'Hey! Are we still on for dinner on Friday? I booked a table at Trattoria Sole for 8pm. Let me know if Marta is coming too 🙂',
  },
];
