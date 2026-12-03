// Reference data. Kept small and readable on purpose: every entry can be reviewed by a human.

// Organisations most often imitated in phishing and scam messages, with their real web addresses.
// "keys" are the names a fake address would imitate (lower-case ASCII).
export const BRANDS = [
  { name: 'PayPal', keys: ['paypal'], domains: ['paypal.com', 'paypal.me', 'paypal-communication.com'] },
  { name: 'Microsoft', keys: ['microsoft', 'office365', 'outlook'], domains: ['microsoft.com', 'office.com', 'live.com', 'outlook.com', 'microsoftonline.com', 'office365.com', 'sharepoint.com', 'onedrive.com', 'msft.net'] },
  { name: 'Apple', keys: ['apple', 'icloud', 'appleid'], domains: ['apple.com', 'icloud.com', 'me.com'] },
  { name: 'Google', keys: ['google', 'gmail'], domains: ['google.com', 'gmail.com', 'youtube.com', 'goo.gl', 'g.co'] },
  { name: 'Amazon', keys: ['amazon'], domains: ['amazon.com', 'amazon.co.uk', 'amazon.it', 'amazon.es', 'amazon.de', 'amazon.fr', 'amazon.ca', 'amazon.in', 'amazon.com.au', 'amazon.com.mx', 'amazon.com.br', 'amazon.co.jp', 'amazon.nl', 'amazon.pl', 'amazon.se', 'amazon.sg', 'amazon.ae', 'amazon.sa', 'amazon.com.tr', 'amazon.com.be', 'amazonaws.com', 'amzn.to', 'a.co'] },
  { name: 'Netflix', keys: ['netflix'], domains: ['netflix.com'] },
  { name: 'Facebook', keys: ['facebook'], domains: ['facebook.com', 'fb.com', 'meta.com', 'facebookmail.com'] },
  { name: 'Instagram', keys: ['instagram'], domains: ['instagram.com'] },
  { name: 'WhatsApp', keys: ['whatsapp'], domains: ['whatsapp.com', 'wa.me'] },
  { name: 'LinkedIn', keys: ['linkedin'], domains: ['linkedin.com', 'lnkd.in'] },
  { name: 'GitHub', keys: ['github'], domains: ['github.com', 'githubusercontent.com', 'github.io'] },
  { name: 'Dropbox', keys: ['dropbox'], domains: ['dropbox.com'] },
  { name: 'DocuSign', keys: ['docusign'], domains: ['docusign.com', 'docusign.net'] },
  { name: 'Adobe', keys: ['adobe'], domains: ['adobe.com'] },
  { name: 'DHL', keys: ['dhl'], domains: ['dhl.com', 'dhl.de', 'dhl.co.uk', 'dhl.it', 'dhl.es', 'dhlparcel.co.uk', 'dhlparcel.es'] },
  { name: 'FedEx', keys: ['fedex'], domains: ['fedex.com'] },
  { name: 'UPS', keys: ['ups'], domains: ['ups.com'] },
  { name: 'USPS', keys: ['usps'], domains: ['usps.com'] },
  { name: 'Royal Mail', keys: ['royalmail'], domains: ['royalmail.com'] },
  { name: 'Poste Italiane', keys: ['poste', 'posteitaliane'], domains: ['poste.it', 'posteitaliane.it'] },
  { name: 'Correos', keys: ['correos'], domains: ['correos.es', 'correos.com'] },
  { name: 'Visa', keys: [], domains: ['visa.com'] },
  { name: 'Mastercard', keys: ['mastercard'], domains: ['mastercard.com'] },
  { name: 'American Express', keys: ['americanexpress', 'amex'], domains: ['americanexpress.com', 'aexp.com'] },
  { name: 'Revolut', keys: ['revolut'], domains: ['revolut.com'] },
  { name: 'Binance', keys: ['binance'], domains: ['binance.com'] },
  { name: 'Coinbase', keys: ['coinbase'], domains: ['coinbase.com'] },
  { name: 'Steam', keys: ['steampowered', 'steamcommunity'], domains: ['steampowered.com', 'steamcommunity.com'] },
  { name: 'Spotify', keys: ['spotify'], domains: ['spotify.com'] },
  { name: 'Booking.com', keys: ['booking'], domains: ['booking.com'] },
  { name: 'Airbnb', keys: ['airbnb'], domains: ['airbnb.com'] },
  { name: 'Zoom', keys: ['zoom'], domains: ['zoom.us', 'zoom.com'] },
  { name: 'Telegram', keys: ['telegram'], domains: ['telegram.org', 't.me'] },
  { name: 'HMRC (UK tax office)', keys: ['hmrc'], domains: ['gov.uk'] },
  { name: 'IRS (US tax office)', keys: ['irs'], domains: ['irs.gov'] },
  { name: 'Agenzia delle Entrate', keys: ['agenziaentrate'], domains: ['agenziaentrate.gov.it'] },
];

// Public link shorteners: the destination is hidden until the link is opened.
export const SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly', 'cutt.ly', 'shorturl.at', 'rb.gy', 't.ly', 's.id', 'tiny.cc', 'v.gd', 'shorte.st', 'bl.ink', 'lnkd.in', 'tiny.one', 'qrco.de', 'short.io', 'u.to', 'clck.ru', 'surl.li',
]);

// Two-part public suffixes (a short list; the full Public Suffix List is much longer).
export const MULTI_PART_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'ltd.uk', 'plc.uk', 'net.uk', 'nhs.uk', 'police.uk',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'co.nz', 'org.nz', 'co.jp', 'ne.jp', 'or.jp', 'co.kr', 'co.in', 'gov.in', 'co.za',
  'com.br', 'com.mx', 'com.ar', 'com.co', 'com.pe', 'com.es', 'gob.es', 'org.es', 'nom.es', 'gov.it', 'edu.it', 'com.tr', 'com.cn', 'com.sg', 'com.my', 'com.hk', 'com.tw', 'com.be', 'com.pl',
  'github.io', 'gitlab.io', 'pages.dev', 'workers.dev', 'netlify.app', 'vercel.app', 'web.app', 'firebaseapp.com', 'blogspot.com', 'herokuapp.com', 'azurewebsites.net', 'appspot.com', 'glitch.me', 'repl.co', 'weebly.com', 'wixsite.com', 'ngrok.io', 'ngrok-free.app', 'r2.dev', 'square.site', 'godaddysites.com', 'webflow.io', 'framer.website', 'carrd.co',
]);

// Address endings that are cheap and frequently abused (but also used by honest sites).
export const ABUSED_TLDS = new Set(['top', 'xyz', 'click', 'link', 'rest', 'icu', 'cyou', 'buzz', 'vip', 'tk', 'ml', 'ga', 'cf', 'gq', 'sbs', 'cfd', 'lat', 'support', 'live', 'online', 'site', 'shop']);
// Endings that read like file extensions.
export const FILE_LIKE_TLDS = new Set(['zip', 'mov']);

// Free webmail: anyone can create an address here in a minute.
export const FREE_MAIL = new Set([
  'gmail.com', 'googlemail.com', 'outlook.com', 'hotmail.com', 'hotmail.co.uk', 'hotmail.it', 'hotmail.es', 'live.com', 'msn.com', 'yahoo.com', 'yahoo.co.uk', 'yahoo.it', 'yahoo.es', 'ymail.com',
  'aol.com', 'icloud.com', 'me.com', 'proton.me', 'protonmail.com', 'gmx.com', 'gmx.de', 'gmx.net', 'web.de', 'mail.com', 'zoho.com', 'yandex.com', 'yandex.ru', 'libero.it', 'virgilio.it', 'tiscali.it', 'alice.it', 'tim.it',
]);

// Attachments that can run code when opened.
export const DANGEROUS_EXT = new Set(['exe', 'scr', 'com', 'pif', 'bat', 'cmd', 'js', 'jse', 'vbs', 'vbe', 'wsf', 'wsh', 'hta', 'ps1', 'msi', 'msix', 'jar', 'lnk', 'cpl', 'reg', 'iso', 'img', 'vhd', 'vhdx', 'appx', 'apk', 'dmg', 'pkg', 'one', 'chm', 'xll', 'svg']);
export const MACRO_EXT = new Set(['docm', 'xlsm', 'pptm', 'dotm', 'xltm', 'xlam', 'ppam', 'xlsb']);
export const ARCHIVE_EXT = new Set(['zip', 'rar', '7z', 'gz', 'tgz', 'cab', 'ace', 'arj', 'tar']);
export const WEBPAGE_EXT = new Set(['html', 'htm', 'shtml', 'xhtml', 'mht', 'mhtml']);
