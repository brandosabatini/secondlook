// The persuasion techniques behind scam messages, in English, Italian and Spanish.
// Grammar and spelling are deliberately NOT used as signals: AI tools now write fluent scams.
// Each rule describes the *pressure* in the message, which a scammer cannot remove without
// losing the reason the scam works.

// \b in JavaScript only knows ASCII letters, which breaks words like "mamá" or "código".
// `B` is a Unicode-aware word boundary used in every pattern below.
const B = String.raw`(?:(?<![\p{L}\p{N}])(?=[\p{L}\p{N}])|(?<=[\p{L}\p{N}])(?![\p{L}\p{N}]))`;
const re = (src) => new RegExp(src.replace(/\\b/g, B), 'giu');

// A match is ignored if one of these words comes just before it: "never share this code".
const NEGATION = /(never|don'?t|do not|won'?t|will not|we will never|not|mai|non|nunca|jam[aá]s|no)\W+(\w+\W+){0,3}$/iu;

export const RULES = [
  {
    id: 'otp-request', strength: 'strong', label: 'Asks you to pass on a code', negatable: true,
    why: 'A code sent to your phone is the last lock on your account. Whoever has it can take over your account, WhatsApp or bank login. No real company or friend needs you to pass it on.',
    patterns: [
      String.raw`\b(send|share|forward|tell|give|read|text)\b\s+(me|us|it to me|it back)\b[^.!?\n]{0,40}\b(code|otp|pin|passcode)s?\b`,
      String.raw`\b(code|otp|passcode)\b[^.!?\n]{0,50}\b(send|forward|share|text)\b[^.!?\n]{0,15}\b(it|me|us|back)\b`,
      String.raw`\b(send|share|forward|give|read|tell)\b\s+(the|that|this|your)\s+(\d-digit\s+)?(code|otp|pin|passcode)s?\b[^.!?\n]{0,25}\b(to me|with me|to us|with us|back)\b`,
      String.raw`\b(what('?s| is) the|tell me the|read me the)\s+(\d-digit\s+)?(code|otp|passcode)\b`,
      String.raw`\b(invia|inviami|invialo|invii|mi invii|manda|mandami|mandalo|mandi|mi mandi|gira|girami|giralo|giri|mi giri|inoltra|inoltrami|inoltri|dimmi|mi dica|comunica|comunicami|comunichi|leggimi|passami|mi passi|rimanda|rimandami|rimandi)\b[^.!?\n]{0,40}\bcodic[ei]\b`,
      String.raw`\bcodic[ei]\b[^.!?\n]{0,60}\b(inviarmelo|mandarmelo|girarmelo|inoltrarmelo|dirmelo|rimandarmelo)\b`,
      String.raw`\b(env[ií]a|env[ií]ame|env[ií]amelo|reenv[ií]a|reenv[ií]ame|reenv[ií]amelo|m[aá]ndame|m[aá]ndamelo|p[aá]same|p[aá]samelo|dime|d[ií]melo|comparte)\b[^.!?\n]{0,40}\bc[oó]digo\b`,
      String.raw`\bc[oó]digo\b[^.!?\n]{0,60}\b(reenv[ií]a|reenviar|reenviarlo|reenv[ií]amelo|env[ií]a|enviarlo|env[ií]amelo|p[aá]samelo|d[ií]melo|lo (pasas|mandas|env[ií]as|reenv[ií]as|dices|puedes (reenviar|enviar|pasar|mandar)))\b`,
    ],
  },
  {
    id: 'credential-request', strength: 'moderate', label: 'Asks you to log in or confirm your details', negatable: true,
    why: 'Fake login pages copy the real one perfectly. A message that sends you to "verify" or "confirm" your account is the most common way passwords are stolen.',
    patterns: [
      String.raw`\b(verify|confirm|update|validate|re-?enter|reactivate|unlock|restore|re-?confirm)\b[^.!?\n]{0,20}\b(your|the|this)?\s*(account|identity|password|details|information|login|log-in|credentials|payment|card|billing|profile)\b`,
      String.raw`\b(log ?in|sign ?in)\b\s*(here|now|below|using the link|through the link|via the link|with the link|to (verify|confirm|restore|unlock|avoid))\b`,
      String.raw`\b(verific\w*|conferm\w*|aggiorn\w*|riattiv\w*|sblocc\w*)\b[^.!?\n]{0,25}\b(dati|account|conto|identit[aà]|password|credenziali|carta|profilo)\b`,
      String.raw`\b(accedi|accedere|effettua l'accesso)\b\s*(qui|subito|ora|al link|dal link|tramite il link)`,
      String.raw`\b(verifi\w*|confirm\w*|actualic\w*|actualiz\w*|reactiv\w*|desbloque\w*)\b[^.!?\n]{0,25}\b(datos|cuenta|identidad|contrase[ñn]a|credenciales|tarjeta|perfil)\b`,
      String.raw`\b(inicia sesi[oó]n|inicie sesi[oó]n|accede|acceda)\b\s*(aqu[ií]|ahora|en el enlace|desde el enlace)`,
    ],
  },
  {
    id: 'urgency', strength: 'moderate', label: 'Rushes you',
    why: 'Pressure to act fast is there to stop you from thinking or checking. Real organisations give you time and other ways to sort things out.',
    patterns: [
      String.raw`\b(urgent|urgently|immediately|right away|right now|asap|as soon as possible|act now|time[- ]sensitive|today only|before it'?s too late)\b`,
      String.raw`\b(within|in the next)\s+\d+\s*(hours?|hrs?|h|minutes?|mins?|days?)\b`,
      String.raw`\b(final|last)\s+(notice|warning|reminder|chance|attempt)\b`,
      String.raw`\b(expires?|expiring|will expire)\s+(today|soon|tonight)\b`,
      String.raw`\b(urgente|urgentemente|subito|immediatamente|al pi[uù] presto|ultimo avviso|ultima possibilit[aà]|scade (oggi|tra|entro))\b`,
      String.raw`\bentro\s+(\d+|le prossime \d+)\s*(ore|minuti|giorni)\b`,
      String.raw`\b(urgente|inmediatamente|de inmediato|ahora mismo|cuanto antes|hoy mismo|[uú]ltimo aviso|expira (hoy|pronto|en))\b`,
      String.raw`\ben (las pr[oó]ximas )?\d+\s*(horas|minutos|d[ií]as)\b`,
    ],
  },
  {
    id: 'threat', strength: 'moderate', label: 'Threatens a loss or a penalty',
    why: 'Fear of losing an account, a parcel or money makes people act before they check. Scammers invent the problem so they can sell you the "fix".',
    patterns: [
      String.raw`\b(account|card|service|access|profile|mailbox|subscription|number|computer|device|pc|phone)\b[^.!?\n]{0,30}\b(suspended|locked|blocked|disabled|closed|terminated|restricted|deactivated|frozen|on hold|compromised)\b`,
      String.raw`\b(legal action|arrest(ed)?|warrant|lawsuit|prosecut\w+|a fine|fined|penalty|penalties)\b`,
      String.raw`\bwill be (deleted|removed|returned|destroyed|cancell?ed|closed|suspended|disabled)\b`,
      String.raw`\b(lose access|permanently (deleted|closed|lost))\b`,
      String.raw`\b(sospes[oaie]|bloccat[oaie]|disattivat[oaie]|limitat[oaie]|multa|sanzione|denuncia|azioni legali)\b`,
      String.raw`\bverr[aà] (cancellat|eliminat|restituit|bloccat|sospes|chius)\w*`,
      String.raw`\b(suspendid[oa]s?|bloquead[oa]s?|desactivad[oa]s?|restringid[oa]s?|multa|sanci[oó]n|denuncia|acciones legales)\b`,
      String.raw`\bser[aá] (eliminad|devuelt|bloquead|cancelad|suspendid|cerrad)\w*`,
    ],
  },
  {
    id: 'payment-untraceable', strength: 'strong', label: 'Wants gift cards or crypto',
    why: 'Gift cards and cryptocurrency cannot be traced or reversed. No real company, government office or boss asks to be paid this way.',
    patterns: [
      String.raw`\b(gift ?cards?|(itunes|apple|google play|steam|amazon|vanilla|ebay|razer) (gift )?cards?)\b`,
      String.raw`\b(bitcoins?|btc|crypto|cryptocurrenc(y|ies)|usdt|tether|ethereum|wallet address|bitcoin atm)\b`,
      String.raw`\b(cart[ae] regalo|buoni? (regalo|amazon)|paysafecard|ricarica postepay)\b`,
      String.raw`\b(tarjetas? (de )?regalo|paysafecard|criptomonedas?)\b`,
    ],
  },
  {
    id: 'payment-change', strength: 'strong', label: 'Says the bank details have changed',
    why: '"Please pay our new account" is the core of invoice and CEO fraud. Once the money arrives it is usually gone within hours.',
    patterns: [
      String.raw`\b(new|updated|changed|different|alternative)\s+(bank|banking|account|payment|wire)\s+(details|information|account|number|instructions)\b`,
      String.raw`\b(bank|account|payment|banking)\s+(details|information)\s+(have|has)\s+(changed|been updated)\b`,
      String.raw`\b(nuovo|nuove|nuova|diverso|diverse|aggiornat[oe])\s+(iban|conto|coordinate( bancarie)?)\b`,
      String.raw`\bcoordinate bancarie\s+(sono )?(cambiate|variate|aggiornate)\b`,
      String.raw`\b(nuevo|nueva|nuevos|nuevas|distint[oa]|otra)\s+(iban|cuenta|n[uú]mero de cuenta|datos bancarios)\b`,
      String.raw`\bdatos bancarios\s+(han )?(cambiado|sido actualizados)\b`,
    ],
  },
  {
    id: 'money-request', strength: 'moderate', label: 'Asks you to send or pay money',
    why: 'A request for money in a message, especially small "fees", is the moment a scam turns into a loss. Check the request in a way the sender cannot control.',
    patterns: [
      String.raw`\b(send|transfer|pay|lend|wire)\b[^.!?\n]{0,30}((£|\$|€)\s?\d[\d,.]*|\b\d[\d,.]*\s?(£|€|euros?|pounds|dollars|eur|gbp|usd)\b|\bmoney\b|\bthe (amount|fee|balance)\b)`,
      String.raw`\bpay (a|the) (small )?(fee|charge|amount|balance)\b`,
      String.raw`\b(customs|delivery|redelivery|re-delivery|shipping|handling|processing|release|clearance)\s+(fee|charge|duty|payment|cost)\b`,
      String.raw`\b(unpaid|outstanding|overdue)\s+(fee|bill|invoice|amount|balance|toll|charge)\b`,
      String.raw`\b(fare|fai|farmi|puoi fare)\s+(un )?bonifico\b`,
      String.raw`\b(inviare|inviarmi|mandare|mandarmi|prestarmi|pagare|versare|ricaricare)\b[^.!?\n]{0,25}(€\s?\d[\d,.]*|\d[\d,.]*\s?(€|euro)|\beuro\b|\bsoldi\b)`,
      String.raw`\b(spese|costi|tassa|contributo)\s+(di\s+)?(spedizione|consegna|dogana|doganali|giacenza|sdoganamento)\b`,
      String.raw`\b(hacer|haz|haces|hace|hacerme|hazme|puedes hacer|puedes hacerme)\s+(una )?(transferencia|bizum)\b`,
      String.raw`\b(enviar|enviarme|mandar|mandarme|prestarme|pagar|ingresar)\b[^.!?\n]{0,25}(€\s?\d[\d,.]*|\d[\d,.]*\s?(€|euros?)|\beuros?\b|\bdinero\b)`,
      String.raw`\b(gastos|tasa|tarifa|cargo)\s+(de\s+)?(env[ií]o|entrega|aduana|gesti[oó]n)\b`,
    ],
  },
  {
    id: 'secrecy', strength: 'moderate', label: 'Asks you to keep it secret',
    why: 'Secrecy cuts you off from the people who would spot the scam: a colleague, your bank, your family.',
    patterns: [
      String.raw`\bkeep (this|it|that)\s+(confidential|between us|private|quiet|secret|to yourself)\b`,
      String.raw`\b(between (you and me|us)|don'?t tell (anyone|anybody|your|the)|do not (tell|discuss|mention))\b`,
      String.raw`\b(resti|rimanga|tienilo|tenere)\s+(tra noi|riservat\w*|segret\w*)\b`,
      String.raw`\b(non dirlo|non dire niente|non parlarne|tra di noi)\b`,
      String.raw`\b(entre nosotros|confidencial|no se lo digas|no le digas|no lo comentes|no digas nada)\b`,
    ],
  },
  {
    id: 'avoid-call', strength: 'moderate', label: 'Gives a reason not to talk on the phone',
    why: 'Hearing a real voice would expose the scam, so scammers always have an excuse: a broken microphone, a meeting, a bad line.',
    patterns: [
      String.raw`\b(don'?t|do not|please don'?t|can'?t|cannot|can not|unable to)\s+(call|phone|ring|talk|speak|take (any )?calls)\b`,
      String.raw`\b(mic|microphone|speaker)\b[^.!?\n]{0,15}\b(broken|not working|isn'?t working|doesn'?t work)\b`,
      String.raw`\b(in a meeting|in meetings all day)\b[^.!?\n]{0,30}\b(can'?t|cannot|unable)\b`,
      String.raw`\bnon\s+(chiamarmi|chiamare|posso parlare|posso rispondere|riesco a parlare)\b`,
      String.raw`\bmicrofono\s+(rotto|non funziona)\b`,
      String.raw`\bno\s+(me llames|llames|puedo hablar|puedo llamar|puedo atender)\b`,
      String.raw`\bmicr[oó]fono\s+(roto|no funciona)\b`,
    ],
  },
  {
    id: 'authority', strength: 'weak', label: 'Claims to be someone in charge',
    why: 'Messages from a "boss", "IT department", "bank security team" or "police" use authority so that you do not question them. Anyone can type a title.',
    patterns: [
      String.raw`\b(ceo|cfo|managing director|finance director|your manager|your boss|it (department|support|team|helpdesk|service ?desk)|help ?desk|security (team|department)|fraud (team|department)|police|tax (office|authority)|hmrc|irs|customs (office|department))\b`,
      String.raw`\b(amministratore delegato|direttore|ufficio (it|informatico)|assistenza tecnica|polizia|carabinieri|agenzia delle entrate|guardia di finanza|ufficio antifrode)\b`,
      String.raw`\b(director general|departamento de (it|inform[aá]tica|sistemas)|soporte t[eé]cnico|equipo de soporte|polic[ií]a|guardia civil|hacienda|agencia tributaria|departamento de fraude)\b`,
    ],
  },
  {
    id: 'new-number', strength: 'moderate', label: 'Says it is someone you know on a new number',
    why: 'Scammers pose as a son, daughter or friend who "lost their phone", so you trust a number you have never seen.',
    patterns: [
      String.raw`\b((this is )?my new (number|phone|mobile)|new number)\b`,
      String.raw`\b(lost|broke|dropped|damaged|smashed|cracked)\s+my\s+(phone|mobile|cell)\b`,
      String.raw`\b(hi|hello|hey)\s+(mum|mom|mam|mummy|mommy|dad|daddy)\b`,
      String.raw`\b(mio nuovo numero|nuovo numero|numero nuovo)\b`,
      String.raw`\b(perso|rotto|caduto|ho rotto|si [eè] rotto)\s+(il\s+)?(telefono|cellulare)\b`,
      String.raw`\bciao\s+(mamma|mami|pap[aà]|ma|pa)\b`,
      String.raw`\b(mi nuevo n[uú]mero|nuevo n[uú]mero|n[uú]mero nuevo)\b`,
      String.raw`\b(perd[ií]|se me rompi[oó]|se me cay[oó]|romp[ií])\s+(el|mi)\s+(m[oó]vil|celular|tel[eé]fono)\b`,
      String.raw`\bhola\s+(mam[aá]|mami|pap[aá]|papi)\b`,
    ],
  },
  {
    id: 'channel-switch', strength: 'moderate', label: 'Moves you to another app',
    why: 'Moving the conversation to WhatsApp, Telegram or a phone call takes you away from the spam filters and records of the original channel.',
    patterns: [
      String.raw`\b(whatsapp|telegram|signal|text|message|dm)\s+(me|us)\s+(on|at)\b`,
      String.raw`\b(reply|contact|message|chat|write|reach)\s+(me|us)?\s*(on|via|through)\s+(whatsapp|telegram|signal)\b`,
      String.raw`\b(move|continue)\s+(this|the|our)\s+(conversation|chat)\s+(to|on)\b`,
      String.raw`\b(scrivimi|scriveteci|contattami|contattaci|rispondi)\s+(su|via|tramite)\s+(whatsapp|telegram|signal)\b`,
      String.raw`\b(escr[ií]beme|escr[ií]benos|cont[aá]ctame|cont[aá]ctanos|resp[oó]ndeme)\s+(por|a|al|en)\s+(whatsapp|telegram|signal)\b`,
    ],
  },
  {
    id: 'callback', strength: 'moderate', label: 'Asks you to call a number in the message',
    why: 'The number in the message leads to the scammer, who then plays the "bank" or "support". Use a number you find yourself.',
    patterns: [
      String.raw`\b(call|phone|ring)\s+(us|me|this number|the number( below)?|our (team|helpline|support|fraud team|hotline)|support|customer service)\s*(now|immediately|on|at|:)`,
      String.raw`\b(call|phone|ring)\b[^.!?\n]{0,40}(\+|\b00?)\d[\d\s().-]{6,}`,
      String.raw`\b(chiama|chiami|contatta|contatti)\s+(il numero|questo numero|subito|il nostro (servizio|numero))\b`,
      String.raw`\b(llama|llame|contacta|contacte)\s+(al n[uú]mero|a este n[uú]mero|ahora|inmediatamente|a nuestro)\b`,
    ],
  },
  {
    id: 'remote-access', strength: 'strong', label: 'Asks you to install an app or give remote access',
    why: 'Remote-access apps hand someone full control of your computer or phone, including your banking app. Real support never cold-calls or messages you to install one.',
    patterns: [
      String.raw`\b(anydesk|teamviewer|quick ?support|rustdesk|ultraviewer|supremo|logmein|screenconnect|remote (access|desktop|control|session|assistance)|screen ?shar(e|ing))\b`,
      String.raw`\b(install|download)\s+(this|the|our|an?)\s+(app|application|software|program|tool)\b`,
      String.raw`\b(accesso remoto|controllo remoto|installa(re)?\s+(l'app|questa app|il programma|l'applicazione|questa applicazione))\b`,
      String.raw`\b(acceso remoto|control remoto|instal[ae]\s+(la|esta)\s+(app|aplicaci[oó]n)|instal[ae]\s+(el|este)\s+programa)\b`,
    ],
  },
  {
    id: 'reward', strength: 'moderate', label: 'Promises a prize, refund or easy money',
    why: 'An unexpected reward makes you want to believe it. Scammers use it to collect a "small fee" or your card details.',
    patterns: [
      String.raw`\b(you('ve| have)? (won|been selected|been chosen)|winner|prize|lottery|jackpot|claim (your|the) (prize|reward|refund|gift|money|compensation)|inheritance|guaranteed (return|profit)s?)\b`,
      String.raw`\b(tax )?refund (of|is waiting|is pending|available)\b`,
      String.raw`\b(hai vinto|vincitore|vincita|premio|eredit[aà]|(sei stato|[eè] stato) selezionat\w*|rimborso (di|in attesa|disponibile))\b`,
      String.raw`\b(has ganado|ha ganado|ganador|premio|herencia|(has|ha) sido seleccionad\w*|reembolso (de|pendiente|disponible))\b`,
    ],
  },
  {
    id: 'delivery', strength: 'weak', label: 'Uses a parcel delivery as the story',
    why: 'Almost everyone is waiting for a parcel, so a delivery problem sounds believable. Couriers do not ask for fees through text links.',
    patterns: [
      String.raw`\b(parcel|package|shipment|courier|redelivery|re-delivery|delivery attempt|tracking number)\b`,
      String.raw`\b(pacco|spedizione|corriere|giacenza|tentativo di consegna)\b`,
      String.raw`\b(paquete|env[ií]o|mensajero|intento de entrega)\b`,
    ],
  },
  {
    id: 'generic-greeting', strength: 'weak', label: 'Does not use your name',
    why: 'Mass scams are sent to thousands of people, so they cannot address you by name. (Some honest newsletters do this too.)',
    patterns: [
      String.raw`\bdear (customer|user|client|member|account ?holder|sir|madam|valued|beneficiary|friend)\b`,
      String.raw`\b(gentile|caro|egregio) (cliente|utente)\b`,
      String.raw`\b(estimad[oa]|querid[oa]) (cliente|usuari[oa])\b`,
    ],
  },
  {
    id: 'qr-code', strength: 'moderate', label: 'Asks you to scan a QR code',
    why: 'A QR code hides the web address, so you cannot check it before your phone opens it.',
    patterns: [String.raw`\b(scan|scanning)\b[^.!?\n]{0,20}\bqr\b`, String.raw`\b(qr code|codice qr|c[oó]digo qr)\b`],
  },
  {
    id: 'attachment-password', strength: 'moderate', label: 'Gives a password for an attachment',
    why: 'Password-protected files cannot be checked by antivirus scanners, which is why malware is often sent this way.',
    patterns: [
      String.raw`\b(password|passcode|pin)\b[^.!?\n]{0,20}\b(for|to open)\b[^.!?\n]{0,20}\b(attached|attachment|file|zip|document|archive)\b`,
      String.raw`\bpassword\b[^.!?\n]{0,15}\b(per aprire|del file|dell'allegato|dell'archivio)\b`,
      String.raw`\bcontrase[ñn]a\b[^.!?\n]{0,15}\b(del archivio|del archivo|para abrir|del adjunto)\b`,
    ],
  },
];

for (const r of RULES) r.compiled = r.patterns.map(re);

/** Every place in `text` where a rule matched: [{ rule, index, length, text }] */
export function matchRules(text) {
  const hits = [];
  for (const rule of RULES) {
    for (const rx of rule.compiled) {
      rx.lastIndex = 0;
      for (const m of text.matchAll(rx)) {
        if (!m[0].trim()) continue;
        if (rule.negatable && NEGATION.test(text.slice(Math.max(0, m.index - 30), m.index))) continue;
        hits.push({ rule, index: m.index, length: m[0].length, text: m[0] });
      }
    }
  }
  // Drop hits that sit inside a longer hit of the same rule ("between us" inside "keep this between us").
  hits.sort((a, b) => a.index - b.index || b.length - a.length);
  return hits.filter((h, i) => !hits.some((o, j) => j !== i && o.rule === h.rule && o.index <= h.index && o.index + o.length >= h.index + h.length && (o.length > h.length || j < i)));
}
