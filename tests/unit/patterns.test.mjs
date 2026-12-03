import { test } from 'node:test';
import assert from 'node:assert/strict';
import { matchRules, RULES } from '../../src/core/patterns.js';
import { analyze } from '../../src/core/analyze.js';

const ruleIds = (t) => [...new Set(matchRules(t).map((h) => h.rule.id))];

// At least one English, Italian and Spanish phrase for each technique.
const CASES = {
  'otp-request': ['Please send me the 6-digit code you just got', 'Mi giri il codice che ti è arrivato?', 'Te llegó un código, ¿me lo pasas? reenvíamelo'],
  'credential-request': ['Please verify your account here', 'Verifica i tuoi dati al link', 'Confirme sus datos en el enlace'],
  urgency: ['You must act now', 'Rispondi entro 24 ore', 'Hazlo hoy mismo'],
  threat: ['Your account has been suspended', 'Il conto verrà bloccato', 'Su cuenta ha sido bloqueada'],
  'payment-untraceable': ['Buy two Steam gift cards', 'Compra una carta regalo', 'Paga con tarjeta regalo'],
  'payment-change': ['Please use our new bank details', 'Il nostro nuovo IBAN è', 'Nuestra nueva cuenta es'],
  'money-request': ['Can you send £200 today', 'Puoi fare un bonifico?', '¿Puedes hacerme una transferencia?'],
  secrecy: ['Keep this between us', 'Che resti tra noi', 'Que quede entre nosotros'],
  'avoid-call': ["Please don't call, I can't talk", 'Non chiamarmi adesso', 'No me llames, no puedo hablar'],
  authority: ['This is the IT department', "Sono dell'ufficio IT", 'Le escribe la Agencia Tributaria'],
  'new-number': ['Hi Mum this is my new number', 'Ciao mamma, nuovo numero', 'Hola mamá, mi nuevo número'],
  'channel-switch': ['Text me on WhatsApp', 'Scrivimi su Telegram', 'Escríbeme por WhatsApp'],
  callback: ['Call us now on the number below', 'Chiama il numero indicato', 'Llame al número 900 000 000'],
  'remote-access': ['Install AnyDesk so we can help', "Installa l'app per l'accesso remoto", 'Instale la aplicación de acceso remoto'],
  reward: ["Congratulations, you've won a prize", 'Hai vinto un premio', 'Has ganado un premio'],
  delivery: ['Your parcel is waiting', 'Il tuo pacco è in giacenza', 'Su paquete está retenido'],
  'generic-greeting': ['Dear customer,', 'Gentile cliente,', 'Estimado cliente,'],
  'qr-code': ['Scan the QR code to pay', 'Inquadra il codice QR', 'Escanea el código QR'],
  'attachment-password': ['The password to open the attached file is 1234', "La password per aprire l'allegato è 1234", 'La contraseña para abrir el adjunto es 1234'],
};

test('every rule has English, Italian and Spanish examples that match', () => {
  assert.deepEqual(Object.keys(CASES).sort(), RULES.map((r) => r.id).sort(), 'every rule is covered by this test');
  for (const [id, phrases] of Object.entries(CASES)) {
    for (const p of phrases) assert.ok(ruleIds(p).includes(id), `${id} should match: ${p}`);
  }
});

test('word boundaries work with accented letters', () => {
  assert.ok(ruleIds('Hola mamá!').includes('new-number'));
  assert.ok(!ruleIds('Gentile clientela').includes('generic-greeting'));
  assert.ok(!ruleIds('I bought a giftcardholder').includes('payment-untraceable'));
});

test('legitimate "we sent you a code" messages are not code theft', () => {
  for (const t of ["We'll send you a code by text.", 'We sent a 6-digit code to your phone.', 'Ti invieremo un codice via SMS.', 'Te enviamos un código por SMS.']) {
    assert.ok(!ruleIds(t).includes('otp-request'), t);
  }
  assert.ok(ruleIds("What's the code you just received?").includes('otp-request'));
  assert.ok(ruleIds('Share the code with me please').includes('otp-request'));
});

test('negated requests are not flagged ("never share this code")', () => {
  for (const t of ['Never share this code with anyone.', 'Do not share the code.', 'We will never ask you to confirm your password.', 'Non inviare il codice a nessuno.', 'Nunca envíes el código a nadie.']) {
    assert.deepEqual(ruleIds(t).filter((i) => i === 'otp-request' || i === 'credential-request'), [], t);
  }
});

test('everyday messages stay calm (false-positive corpus)', () => {
  const everyday = [
    'Your Amazon order #112-4455 has shipped. Track it in the Amazon app or at https://www.amazon.co.uk/your-orders',
    'Reminder: your dentist appointment is tomorrow at 10:30. Reply C to confirm.',
    'Can you send me the photos from the weekend? The ones from the beach were great',
    'Meeting moved to 3pm, room B204. Agenda: https://docs.google.com/document/d/abc123',
    'Your package was delivered to your safe place (front porch) at 14:02.',
    'Ciao! Ci vediamo stasera alle 8 da Marco? Porto io il vino',
    'Il tuo pacco è stato consegnato. Grazie per aver scelto il nostro servizio.',
    'Hola, ¿quedamos mañana para el café? Te envío la ubicación luego',
    'Tu pedido ha sido enviado y llegará el jueves.',
    'Hi team, the release is on Friday. Please review the PR on github.com/acme/app/pull/12 first.',
    'Your one-time passcode is 554 201. Do not share it with anyone. It expires in 5 minutes.',
    'Mum, can you pick me up at 6 from football? My phone is on 5% so I might not answer',
    'Il codice di verifica è 123456. Non condividerlo con nessuno.',
    'Tu código de verificación es 829311. No lo compartas con nadie.',
    "We've updated our privacy policy. You can read it at https://www.netflix.com/privacy",
    "I'll transfer you the money for the concert tickets tonight, thanks for booking!",
    'Dear Professor Smith, please find attached my assignment. Kind regards, Ana',
    'The server will be restarted tonight at 22:00 for maintenance, expect 10 minutes of downtime.',
    'Your subscription renews on 12 December. Manage it in your account settings.',
  ];
  for (const t of everyday) {
    const r = analyze(t);
    assert.equal(r.level, 'low', `${t} -> ${r.active.map((s) => s.id)}`);
    assert.equal(r.strong, 0, t);
  }
});
