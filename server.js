const express = require('express');
const { Resend } = require('resend');
const fs = require('fs');
const path = require('path');
const multer = require('multer');
const { randomUUID, createHmac, createHash, timingSafeEqual } = require('crypto');

const app = express();
const upload = multer({ storage: multer.memoryStorage() });

// ─── HEALTH CHECK (unauthenticated) ───────────────────────────────────────────
app.get('/health', (req, res) => res.send('ok'));

// ─── AUTH ─────────────────────────────────────────────────────────────────────
const AUTH_USER = process.env.AUTH_USER;
const AUTH_PASS = process.env.AUTH_PASS;
const SESSION_COOKIE = 'send_auth';
const SESSION_MAX_AGE_MS = 30 * 24 * 60 * 60 * 1000; // 30 days

function parseCookies(req) {
  const out = {};
  const header = req.headers.cookie;
  if (!header) return out;
  header.split(';').forEach(pair => {
    const i = pair.indexOf('=');
    if (i === -1) return;
    out[pair.slice(0, i).trim()] = decodeURIComponent(pair.slice(i + 1).trim());
  });
  return out;
}

function signSession(expiry) {
  return createHmac('sha256', AUTH_PASS).update(`${AUTH_USER}:${expiry}`).digest('hex');
}

function verifySessionCookie(value) {
  if (!value) return false;
  const [expiryStr, sig] = value.split('.');
  const expiry = Number(expiryStr);
  if (!expiry || !sig || Date.now() > expiry) return false;
  const expected = signSession(expiry);
  return expected.length === sig.length && timingSafeEqual(Buffer.from(sig), Buffer.from(expected));
}

function setSessionCookie(req, res) {
  const expiry = Date.now() + SESSION_MAX_AGE_MS;
  const value = `${expiry}.${signSession(expiry)}`;
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';
  const attrs = [
    `${SESSION_COOKIE}=${encodeURIComponent(value)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${Math.floor(SESSION_MAX_AGE_MS / 1000)}`,
  ];
  if (isHttps) attrs.push('Secure');
  res.set('Set-Cookie', attrs.join('; '));
}

if (AUTH_USER && AUTH_PASS) {
  app.use(express.urlencoded({ extended: false }));

  app.get('/login', (req, res) => {
    if (verifySessionCookie(parseCookies(req)[SESSION_COOKIE])) return res.redirect('/');
    res.type('html').send(LOGIN_PAGE());
  });

  app.post('/login', (req, res) => {
    const { username, password } = req.body || {};
    if (username !== AUTH_USER || password !== AUTH_PASS) {
      return res.type('html').send(LOGIN_PAGE('Invalid username or password.'));
    }
    setSessionCookie(req, res);
    res.redirect('/');
  });

  app.post('/logout', (req, res) => {
    res.set('Set-Cookie', `${SESSION_COOKIE}=; Path=/; HttpOnly; Max-Age=0`);
    res.redirect('/login');
  });

  app.use((req, res, next) => {
    if (verifySessionCookie(parseCookies(req)[SESSION_COOKIE])) return next();
    if (req.path.startsWith('/api/')) return res.status(401).json({ error: 'Authentication required.' });
    res.redirect('/login');
  });
}

function LOGIN_PAGE(error) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Sign in – Email Sender</title>
<style>
  body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center; background:#f7f3ee; font-family:'Helvetica Neue',Helvetica,Arial,sans-serif; }
  form { background:#fffdf9; border:1px solid #f0e8de; border-radius:12px; padding:32px; width:280px; box-shadow:0 2px 16px rgba(0,0,0,0.07); }
  h1 { margin:0 0 20px; font-size:16px; color:#3d2e24; }
  label { display:block; font-size:12px; font-weight:600; color:#3d2e24; margin-bottom:4px; }
  input { width:100%; padding:8px 10px; margin-bottom:14px; border:1px solid #e0d5c8; border-radius:6px; font-size:14px; box-sizing:border-box; }
  button { width:100%; padding:10px; border:none; border-radius:6px; background:#e8956d; color:#fff; font-size:14px; font-weight:600; cursor:pointer; }
  .error { color:#c0392b; font-size:12px; margin:-6px 0 14px; }
</style>
</head>
<body>
  <form method="POST" action="/login">
    <h1>Email Sender – Sign in</h1>
    ${error ? `<div class="error">${error}</div>` : ''}
    <label for="username">Username</label>
    <input type="text" id="username" name="username" autocomplete="username" required autofocus>
    <label for="password">Password</label>
    <input type="password" id="password" name="password" autocomplete="current-password" required>
    <button type="submit">Sign in</button>
  </form>
</body>
</html>`;
}

app.use(express.json({ limit: '2mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// ─── STORAGE ──────────────────────────────────────────────────────────────────
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const HISTORY_FILE = path.join(DATA_DIR, 'history.json');
const TEMPLATES_FILE = path.join(DATA_DIR, 'templates.json');
const DRAFTS_FILE = path.join(DATA_DIR, 'drafts.json');
const SEEDED_FILE = path.join(DATA_DIR, 'seeded-templates.json');

function ensureDataDir() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(HISTORY_FILE)) fs.writeFileSync(HISTORY_FILE, '[]');
  if (!fs.existsSync(TEMPLATES_FILE)) {
    fs.writeFileSync(TEMPLATES_FILE, JSON.stringify([DEFAULT_TEMPLATE], null, 2));
  }
  if (!fs.existsSync(DRAFTS_FILE)) fs.writeFileSync(DRAFTS_FILE, '[]');
  seedBuiltinTemplates();
  upgradeBuiltinTemplates();
  seedBuiltinDrafts();
}

// Adds each built-in template to the stored list exactly once, so new built-ins
// reach existing installs without resurrecting ones the user later deletes.
function seedBuiltinTemplates() {
  let seeded = [];
  try { seeded = JSON.parse(fs.readFileSync(SEEDED_FILE, 'utf8')); } catch {}
  const pending = BUILTIN_TEMPLATES.filter(b => !seeded.includes(b.id));
  if (!pending.length) return;
  let templates = [];
  try { templates = JSON.parse(fs.readFileSync(TEMPLATES_FILE, 'utf8')); } catch { templates = [DEFAULT_TEMPLATE]; }
  for (const b of pending) {
    if (!templates.some(t => t.id === b.id)) templates.push(b);
  }
  fs.writeFileSync(TEMPLATES_FILE, JSON.stringify(templates, null, 2));
  fs.writeFileSync(SEEDED_FILE, JSON.stringify([...seeded, ...pending.map(b => b.id)]));
}

function upgradeBuiltinTemplates() {
  let seeded = [];
  try { seeded = JSON.parse(fs.readFileSync(SEEDED_FILE, 'utf8')); } catch {}
  const pending = BUILTIN_UPGRADES.filter(u => !seeded.includes(u.marker));
  if (!pending.length) return;
  let templates;
  try { templates = JSON.parse(fs.readFileSync(TEMPLATES_FILE, 'utf8')); } catch { return; }
  for (const u of pending) {
    const i = templates.findIndex(t => t.id === u.id);
    if (i !== -1 && createHash('sha1').update(String(templates[i].html)).digest('hex') === u.fromHash) {
      templates[i] = { ...templates[i], html: u.to.html, kind: u.to.kind };
    }
  }
  fs.writeFileSync(TEMPLATES_FILE, JSON.stringify(templates, null, 2));
  fs.writeFileSync(SEEDED_FILE, JSON.stringify([...seeded, ...pending.map(u => u.marker)]));
}

// Same one-time seeding for pre-filled drafts. Ids are prefixed "draft:" in the
// shared seeded list so they can't collide with template ids.
function seedBuiltinDrafts() {
  let seeded = [];
  try { seeded = JSON.parse(fs.readFileSync(SEEDED_FILE, 'utf8')); } catch {}
  const pending = BUILTIN_DRAFTS.filter(b => !seeded.includes('draft:' + b.id));
  if (!pending.length) return;
  let drafts = [];
  try { drafts = JSON.parse(fs.readFileSync(DRAFTS_FILE, 'utf8')); } catch {}
  for (const b of pending) {
    drafts.unshift({
      id: randomUUID(),
      name: b.name,
      savedAt: new Date().toISOString(),
      templateId: b.templateId,
      emailData: b.emailData,
      recipients: [],
    });
  }
  fs.writeFileSync(DRAFTS_FILE, JSON.stringify(drafts, null, 2));
  fs.writeFileSync(SEEDED_FILE, JSON.stringify([...seeded, ...pending.map(b => 'draft:' + b.id)]));
}

function readHistory() {
  ensureDataDir();
  try { return JSON.parse(fs.readFileSync(HISTORY_FILE, 'utf8')); } catch { return []; }
}

function writeHistory(h) {
  fs.writeFileSync(HISTORY_FILE, JSON.stringify(h, null, 2));
}

function readTemplates() {
  ensureDataDir();
  try { return JSON.parse(fs.readFileSync(TEMPLATES_FILE, 'utf8')); } catch { return [DEFAULT_TEMPLATE]; }
}

function writeTemplates(t) {
  fs.writeFileSync(TEMPLATES_FILE, JSON.stringify(t, null, 2));
}

function readDrafts() {
  ensureDataDir();
  try { return JSON.parse(fs.readFileSync(DRAFTS_FILE, 'utf8')); } catch { return []; }
}

function writeDrafts(d) {
  fs.writeFileSync(DRAFTS_FILE, JSON.stringify(d, null, 2));
}

// ─── THEME ────────────────────────────────────────────────────────────────────
const THEME_DEFAULTS = {
  pageBg:      '#f7f3ee',
  cardBg:      '#fffdf9',
  textColor:   '#3d2e24',
  accentColor: '#e8956d',
  headingFont: "Cambria, Georgia, 'Times New Roman', serif",
  bodyFont:    "Calibri, 'Helvetica Neue', Helvetica, Arial, sans-serif",
  titleSize:    40,
  subtitleSize: 13,
  bodySize:     15,
};

function mergeTheme(theme) {
  return { ...THEME_DEFAULTS, ...(theme || {}) };
}

// ─── TEMPLATE RENDERING ───────────────────────────────────────────────────────
function escapeHtml(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

// Renders a "part | part | part" string the same way {{location}} does,
// except the last part is dropped to its own line (used for event detail lines).
function formatDetailParts(str) {
  const parts = String(str || '').split('|').map(s => s.trim()).filter(Boolean);
  if (parts.length === 0) return '';
  if (parts.length === 1) return escapeHtml(parts[0]);
  const last = parts[parts.length - 1];
  const rest = parts.slice(0, -1).map(escapeHtml).join(' &bull; ');
  return `${rest}<br>${escapeHtml(last)}`;
}

// Builds the repeating-event markup for {{eventsHtml}} from a raw events array,
// mirroring how bodyParagraphs is turned into <p> tags below.
function buildEventsHtml(events, theme) {
  const list = Array.isArray(events) ? events : [];
  if (!list.length) return '';
  const raw = mergeTheme(theme);
  const t = {
    accentColor: escapeHtml(String(raw.accentColor)),
    textColor: escapeHtml(String(raw.textColor)),
    headingFont: escapeHtml(String(raw.headingFont)),
    bodyFont: escapeHtml(String(raw.bodyFont)),
    bodySize: escapeHtml(String(raw.bodySize)),
  };
  return list.map((ev, i) => {
    const padTop = i === 0 ? 32 : 28;
    const padBottom = i === list.length - 1 ? 32 : 8;
    const divider = i < list.length - 1
      ? `<tr><td style="padding:28px 44px 0;"><table width="100%" cellpadding="0" cellspacing="0" border="0"><tr><td style="height:1px;background-color:#f0e8de;font-size:0;">&nbsp;</td></tr></table></td></tr>`
      : '';
    return `<tr>
  <td class="body-pad" style="padding:${padTop}px 44px ${padBottom}px;">
    <p style="margin:0 0 6px;font-family:Verdana, Geneva, sans-serif;font-size:12px;font-weight:600;color:${t.accentColor};letter-spacing:0.08em;text-transform:uppercase;">${escapeHtml(ev.date)}</p>
    <h2 style="margin:0 0 10px;font-family:${t.headingFont};font-size:22px;font-weight:normal;color:${t.textColor};">${escapeHtml(ev.title)}</h2>
    <p style="margin:0 0 14px;font-family:${t.bodyFont};font-size:${t.bodySize}px;line-height:1.7;color:${t.textColor};">${escapeHtml(ev.body)}</p>
    <p style="margin:0 0 16px;font-family:${t.bodyFont};font-size:${t.bodySize}px;color:${t.textColor};line-height:1.7;">${formatDetailParts(ev.detail)}</p>
    <a href="${escapeHtml(ev.rsvpLink || '#')}" style="display:inline-block;background-color:${t.accentColor};color:#ffffff;font-family:Verdana, Geneva, sans-serif;font-size:14px;font-weight:600;letter-spacing:0.04em;text-decoration:none;padding:12px 34px;border-radius:50px;">${escapeHtml(ev.rsvpText || 'Register')}</a>
  </td>
</tr>
${divider}`;
  }).join('\n');
}

function isHttpUrl(str) {
  return /^https?:\/\/\S+$/i.test(String(str || '').trim());
}

// Optional RSVP button for {{rsvpHtml}}: empty unless the RSVP URL is a real http(s) link,
// so a blank or "TBD" link simply produces no button. Table-based so Outlook renders it.
function buildRsvpHtml(link, text, theme) {
  if (!isHttpUrl(link)) return '';
  const t = mergeTheme(theme);
  const accent = escapeHtml(String(t.accentColor));
  const font = escapeHtml(String(t.bodyFont));
  const label = escapeHtml((text || '').trim() || 'RSVP on the website');
  return `<table cellpadding="0" cellspacing="0" border="0" style="margin:14px 0 2px;"><tr><td bgcolor="${accent}" style="background-color:${accent};padding:10px 26px;"><a href="${escapeHtml(String(link).trim())}" style="font-family:${font};font-size:15px;font-weight:bold;color:#ffffff;text-decoration:none;">${label}</a></td></tr></table>`;
}

function renderTemplate(html, data, theme) {
  const {
    title = '', subtitle = '', date = '', time = '',
    location = '', rsvpLink = '', rsvpText = '',
    bodyParagraphs = [], contactName = '', contactEmail = '',
    subject = '', events = [],
  } = data;
  const t = mergeTheme(theme);

  const locationFormatted = location
    .split('|')
    .map(s => escapeHtml(s.trim()))
    .filter(Boolean)
    .join(' &bull; ');

  const paragraphsHtml = (Array.isArray(bodyParagraphs) ? bodyParagraphs : [])
    .filter(p => p && p.trim())
    .map(p => `<p style="margin:0 0 1em;">${escapeHtml(p)}</p>`)
    .join('\n');

  const eventsHtml = buildEventsHtml(events, t);

  const tokens = {
    title: escapeHtml(title),
    subtitle: escapeHtml(subtitle),
    date: escapeHtml(date),
    time: escapeHtml(time),
    location: locationFormatted,
    rsvpLink: escapeHtml(rsvpLink),
    rsvpText: escapeHtml(rsvpText),
    bodyParagraphs: paragraphsHtml,
    contactName: escapeHtml(contactName),
    contactEmail: escapeHtml(contactEmail),
    subject: escapeHtml(subject),
    eventsHtml,
    rsvpHtml: buildRsvpHtml(rsvpLink, rsvpText, t),
    themePageBg: escapeHtml(t.pageBg),
    themeCardBg: escapeHtml(t.cardBg),
    themeTextColor: escapeHtml(t.textColor),
    themeAccentColor: escapeHtml(t.accentColor),
    themeHeadingFont: escapeHtml(t.headingFont),
    themeBodyFont: escapeHtml(t.bodyFont),
    themeTitleSize: escapeHtml(String(t.titleSize)),
    themeSubtitleSize: escapeHtml(String(t.subtitleSize)),
    themeBodySize: escapeHtml(String(t.bodySize)),
  };

  return Object.entries(tokens).reduce(
    (out, [key, val]) => out.replace(new RegExp(`\\{\\{${key}\\}\\}`, 'g'), () => val),
    html
  );
}

// ─── DEFAULT TEMPLATE ─────────────────────────────────────────────────────────
const DEFAULT_TEMPLATE = {
  id: 'baking-experience',
  name: 'The Baking Experience',
  theme: { ...THEME_DEFAULTS },
  html: `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta http-equiv="X-UA-Compatible" content="IE=edge">
<title>{{title}}</title>
<style>
  body, table, td, a { -webkit-text-size-adjust: 100%; -ms-text-size-adjust: 100%; }
  table, td { mso-table-lspace: 0pt; mso-table-rspace: 0pt; }
  body { margin: 0; padding: 0; background-color: {{themePageBg}}; font-family: {{themeBodyFont}}; }
  @media only screen and (max-width: 600px) {
    .email-container { width: 100% !important; }
    .outer-td { padding: 16px 8px !important; }
    .header-pad { padding: 36px 24px 28px !important; }
    .body-pad { padding: 28px 24px !important; }
    .footer-pad { padding: 24px 20px !important; }
    .main-title { font-size: 32px !important; }
  }
</style>
</head>
<body style="margin:0;padding:0;background-color:{{themePageBg}};">
<table width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:{{themePageBg}};">
  <tr>
    <td class="outer-td" align="center" style="padding:32px 16px;">
      <table class="email-container" width="560" cellpadding="0" cellspacing="0" border="0" style="max-width:560px;width:100%;margin:0 auto;background-color:{{themeCardBg}};border-radius:12px;overflow:hidden;box-shadow:0 2px 16px rgba(0,0,0,0.07);">
        <!-- HEADER -->
        <tr>
          <td class="header-pad" align="center" style="background-color:{{themeCardBg}};padding:28px 40px 32px;border-bottom:1px solid #f0e8de;">
            <img src="https://ik.imagekit.io/chompchomp/Baking%20Experience%20logo" alt="The Baking Experience" width="480" style="display:block;margin:0 auto 8px;width:480px;max-width:100%;height:auto;">
            <p style="margin:0 0 14px;font-family:{{themeBodyFont}};font-size:{{themeSubtitleSize}}px;font-weight:400;color:#a08878;letter-spacing:0.06em;">{{subtitle}}</p>
            <h1 class="main-title" style="margin:0 0 16px;font-family:{{themeHeadingFont}};font-size:{{themeTitleSize}}px;font-weight:normal;color:{{themeTextColor}};line-height:1.15;letter-spacing:-0.01em;">{{title}}</h1>
          </td>
        </tr>
        <!-- EVENT DETAILS -->
        <tr>
          <td align="center" style="padding:28px 40px 20px;background-color:{{themeCardBg}};">
            <p style="margin:0;font-family:{{themeBodyFont}};font-size:{{themeBodySize}}px;color:{{themeTextColor}};line-height:1.9;">{{date}} &nbsp;&bull;&nbsp; {{time}}<br>{{location}}</p>
          </td>
        </tr>
        <!-- RSVP LINK -->
        <tr>
          <td align="center" style="padding:8px 40px 32px;background-color:{{themeCardBg}};">
            <a href="{{rsvpLink}}" style="font-family:{{themeBodyFont}};font-size:16px;font-weight:700;color:{{themeAccentColor}};text-decoration:none;letter-spacing:0.04em;">{{rsvpText}}</a>
          </td>
        </tr>
        <!-- DIVIDER -->
        <tr>
          <td style="padding:0 40px;">
            <table width="100%" cellpadding="0" cellspacing="0" border="0">
              <tr><td style="height:1px;background-color:#f0e8de;font-size:0;">&nbsp;</td></tr>
            </table>
          </td>
        </tr>
        <!-- BODY COPY -->
        <tr>
          <td class="body-pad" style="padding:32px 44px 24px;font-family:{{themeBodyFont}};font-size:{{themeBodySize}}px;line-height:1.75;color:{{themeTextColor}};">
            {{bodyParagraphs}}
            <p style="margin:0;font-size:13px;color:#a08878;">Questions? Reach out to <a href="mailto:{{contactEmail}}" style="color:{{themeAccentColor}};text-decoration:none;font-weight:600;">{{contactName}}</a>.</p>
          </td>
        </tr>
        <!-- FOOTER -->
        <tr>
          <td class="footer-pad" align="center" style="padding:20px 40px 28px;background-color:#fdf6ef;border-top:1px solid #f0e8de;">
            <p style="margin:0 0 4px;font-family:Calibri,'Helvetica Neue',Helvetica,Arial,sans-serif;font-size:12px;color:#c4a898;letter-spacing:0.08em;">Stories &bull; Recipes &bull; Culture &bull; Tradition</p>
            <p style="margin:0 0 16px;font-family:Cambria,Georgia,'Times New Roman',serif;font-size:13px;font-style:italic;color:#c4a898;">The Baking Experience, a Skadden Experience Employee Group</p>
            <table cellpadding="0" cellspacing="0" border="0" style="margin:0 auto;">
              <tr>
                <td style="padding:0 12px 0 0;">
                  <img src="https://ik.imagekit.io/chompchomp/Skadden%20Experience.png" alt="Skadden Experience" height="48" style="display:block;height:48px;width:auto;max-width:160px;">
                </td>
                <td style="padding:0 0 0 12px;">
                  <img src="https://ik.imagekit.io/chompchomp/Employee%20Groups.png" alt="Employee Groups" height="48" style="display:block;height:48px;width:auto;max-width:160px;">
                </td>
              </tr>
            </table>
          </td>
        </tr>
      </table>
    </td>
  </tr>
</table>
</body>
</html>`,
};

// ─── WINTER HOLIDAY TEMPLATE ──────────────────────────────────────────────────
// Same fields as the default template, with an evergreen / cranberry / gold palette.
const WINTER_TEMPLATE = {
  id: 'winter-holiday',
  name: 'The Gingerbread Summit',
  theme: {
    ...THEME_DEFAULTS,
    pageBg:      '#E8EFE8',
    cardBg:      '#FCF9F2',
    textColor:   '#24362e',
    accentColor: '#A92D32',
  },
  html: `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta http-equiv="X-UA-Compatible" content="IE=edge">
<title>{{title}}</title>
<style>
  body, table, td, a { -webkit-text-size-adjust: 100%; -ms-text-size-adjust: 100%; }
  table, td { mso-table-lspace: 0pt; mso-table-rspace: 0pt; }
  body { margin: 0; padding: 0; background-color: {{themePageBg}}; font-family: {{themeBodyFont}}; }
  @media only screen and (max-width: 600px) {
    .email-container { width: 100% !important; }
    .outer-td { padding: 16px 8px !important; }
    .header-pad { padding: 36px 24px 28px !important; }
    .body-pad { padding: 28px 24px !important; }
    .footer-pad { padding: 24px 20px !important; }
    .main-title { font-size: 32px !important; }
  }
</style>
</head>
<body style="margin:0;padding:0;background-color:{{themePageBg}};">
<table width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:{{themePageBg}};">
  <tr>
    <td class="outer-td" align="center" style="padding:32px 16px;">
      <table class="email-container" width="560" cellpadding="0" cellspacing="0" border="0" style="max-width:560px;width:100%;margin:0 auto;background-color:{{themeCardBg}};border-radius:12px;overflow:hidden;box-shadow:0 2px 16px rgba(20,50,36,0.12);">
        <!-- HOLLY GARLAND -->
        <tr><td style="font-size:0;line-height:0;background-color:#1E4837;"><img src="https://ik.imagekit.io/chompchomp/winter/holly-header.jpg" alt="" width="560" style="display:block;width:100%;max-width:560px;height:auto;"></td></tr>
        <!-- HEADER -->
        <tr>
          <td class="header-pad" align="center" style="background-color:{{themeCardBg}};padding:28px 40px 32px;border-bottom:1px solid #C6A04C;">
            <img src="https://ik.imagekit.io/chompchomp/winter/baking-experience-logo.png" alt="The Baking Experience" width="360" style="display:block;margin:0 auto 8px;width:360px;max-width:100%;height:auto;">
            <p style="margin:0 0 14px;font-family:{{themeBodyFont}};font-size:{{themeSubtitleSize}}px;font-weight:400;color:#586E62;letter-spacing:0.06em;">{{subtitle}}</p>
            <h1 class="main-title" style="margin:0;font-family:{{themeHeadingFont}};font-size:{{themeTitleSize}}px;font-weight:normal;color:{{themeTextColor}};line-height:1.15;letter-spacing:-0.01em;">{{title}}</h1>
          </td>
        </tr>
        <!-- EVENT DETAILS -->
        <tr>
          <td align="center" style="padding:28px 40px 20px;background-color:{{themeCardBg}};">
            <p style="margin:0;font-family:{{themeBodyFont}};font-size:{{themeBodySize}}px;color:{{themeTextColor}};line-height:1.9;">{{date}} &nbsp;&bull;&nbsp; {{time}}<br>{{location}}</p>
          </td>
        </tr>
        <!-- RSVP LINK -->
        <tr>
          <td align="center" style="padding:8px 40px 32px;background-color:{{themeCardBg}};">
            <a href="{{rsvpLink}}" style="font-family:{{themeBodyFont}};font-size:16px;font-weight:700;color:{{themeAccentColor}};text-decoration:none;letter-spacing:0.04em;">{{rsvpText}}</a>
          </td>
        </tr>
        <!-- SNOWFLAKE DIVIDER -->
        <tr><td align="center" style="padding:0 20px;font-size:0;line-height:0;"><img src="https://ik.imagekit.io/chompchomp/winter/snow-divider.png" alt="" width="520" style="display:block;width:100%;max-width:520px;height:auto;"></td></tr>
        <!-- BODY COPY -->
        <tr>
          <td class="body-pad" style="padding:32px 44px 24px;font-family:{{themeBodyFont}};font-size:{{themeBodySize}}px;line-height:1.75;color:{{themeTextColor}};">
            {{bodyParagraphs}}
            <p style="margin:0;font-size:13px;color:#586E62;">Questions? Reach out to <a href="mailto:{{contactEmail}}" style="color:{{themeAccentColor}};text-decoration:none;font-weight:600;">{{contactName}}</a>.</p>
          </td>
        </tr>
        <!-- FOOTER -->
        <tr><td style="font-size:0;line-height:0;background-color:#EEF2EB;"><img src="https://ik.imagekit.io/chompchomp/winter/holly-footer.png" alt="" width="560" style="display:block;width:100%;max-width:560px;height:auto;"></td></tr>
        <tr>
          <td class="footer-pad" align="center" style="padding:4px 40px 28px;background-color:#EEF2EB;">
            <p style="margin:0 0 4px;font-family:Calibri,'Helvetica Neue',Helvetica,Arial,sans-serif;font-size:12px;color:#586E62;letter-spacing:0.08em;">Stories &bull; Recipes &bull; Culture &bull; Tradition</p>
            <p style="margin:0 0 16px;font-family:Cambria,Georgia,'Times New Roman',serif;font-size:13px;font-style:italic;color:#586E62;">The Baking Experience, a Skadden Experience Employee Group</p>
            <table cellpadding="0" cellspacing="0" border="0" style="margin:0 auto;">
              <tr>
                <td style="padding:0 12px 0 0;">
                  <img src="https://ik.imagekit.io/chompchomp/Skadden%20Experience.png" alt="Skadden Experience" height="48" style="display:block;height:48px;width:auto;max-width:160px;">
                </td>
                <td style="padding:0 0 0 12px;">
                  <img src="https://ik.imagekit.io/chompchomp/Employee%20Groups.png" alt="Employee Groups" height="48" style="display:block;height:48px;width:auto;max-width:160px;">
                </td>
              </tr>
            </table>
          </td>
        </tr>
      </table>
    </td>
  </tr>
</table>
</body>
</html>`,
};


const BUILTIN_DRAFTS = [
  {
    id: 'gingerbread-summit',
    name: 'The Gingerbread Summit',
    templateId: 'winter-holiday',
    emailData: {
      subject: '[The Baking Experience] The Gingerbread Summit - Tuesday, December 15th',
      title: 'The Gingerbread Summit',
      subtitle: 'A Seasonal Lunch & Roundtable',
      date: 'Tuesday, December 15th',
      time: '1:00–2:00 PM EST',
      location: 'TBD',
      rsvpLink: '',
      rsvpText: 'RSVP',
      contactName: 'Don Boman',
      contactEmail: 'don.boman@skadden.com',
      bodyParagraphs: [
        "Join us for a spirited roundtable on the season's great questions: gingerbread versus sugar cookies, the proper place of the panettone, and the future of the yule log.",
        'An end of the year lunch will be served, including a cherished Neapolitan custom in the form of Italian flatbreads covered with cheese and tomatoes, accompanied by an assortment of other seasonal treats.',
      ],
    },
  },
  {
    id: 'gingerbread-summit-invite',
    name: 'The Gingerbread Summit (calendar invite)',
    templateId: 'gingerbread-invite',
    emailData: {
      subject: 'Invitation: The Gingerbread Summit - Tuesday, December 15th',
      title: 'The Gingerbread Summit',
      subtitle: 'A Seasonal Lunch & Roundtable',
      date: 'Tuesday, December 15th',
      time: '1:00–2:00 PM EST',
      location: 'TBD',
      contactName: 'Don Boman',
      contactEmail: 'don.boman@skadden.com',
      eventStart: '2026-12-15T13:00',
      eventEnd: '2026-12-15T14:00',
      eventTimezone: 'America/New_York',
      attachInvite: true,
      bodyParagraphs: [
        "Join us for a spirited roundtable on the season's great questions: gingerbread versus sugar cookies, the proper place of the panettone, and the future of the yule log.",
        'An end of the year lunch will be served, including a cherished Neapolitan custom in the form of Italian flatbreads covered with cheese and tomatoes, accompanied by an assortment of other seasonal treats.',
      ],
    },
  },
];

// ─── CALENDAR INVITE TEMPLATE ─────────────────────────────────────────────────
// Compact, fixed-width, Outlook-friendly body for calendar invitations. The invite
// itself carries Accept/Decline; an optional website RSVP button ({{rsvpHtml}}) appears
// only when the RSVP URL is an http(s) link. Download the HTML and, in classic Outlook,
// add the classic "Attach File" command to the Quick Access Toolbar and use Insert >
// Insert as Text (not confirmed for appointment bodies); in new Outlook / Outlook on the
// web paste the rendered page from a browser. Or send it from the app.
const INVITE_TEMPLATE = {
  id: 'gingerbread-invite',
  name: 'The Gingerbread Summit – Calendar Invite',
  kind: 'invite',
  theme: { ...WINTER_TEMPLATE.theme },
  html: `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>{{title}}</title>
</head>
<body style="margin:0;padding:0;background-color:#FFFFFF;">
<table width="560" cellpadding="0" cellspacing="0" border="0" style="width:560px;background-color:{{themeCardBg}};border:1px solid #C6A04C;">
  <tr>
    <td style="font-size:0;line-height:0;background-color:#1E4837;"><img src="https://ik.imagekit.io/chompchomp/winter/holly-header.jpg" alt="" width="560" height="85" border="0" style="display:block;width:560px;height:85px;"></td>
  </tr>
  <tr>
    <td align="center" style="padding:24px 32px 6px;background-color:{{themeCardBg}};">
      <img src="https://ik.imagekit.io/chompchomp/winter/baking-experience-logo.png" alt="The Baking Experience" width="260" height="66" border="0" style="display:block;margin:0 auto 10px;width:260px;height:66px;">
      <p style="margin:0 0 8px;font-family:{{themeBodyFont}};font-size:{{themeSubtitleSize}}px;color:#586E62;letter-spacing:0.06em;">{{subtitle}}</p>
      <h1 style="margin:0 0 6px;font-family:{{themeHeadingFont}};font-size:30px;font-weight:normal;color:{{themeTextColor}};line-height:1.2;">{{title}}</h1>
    </td>
  </tr>
  <tr>
    <td style="padding:12px 32px 16px;background-color:{{themeCardBg}};">
      <table width="100%" cellpadding="0" cellspacing="0" border="0">
        <tr>
          <td width="64" valign="top" style="padding:4px 0;font-family:{{themeBodyFont}};font-size:{{themeBodySize}}px;font-weight:bold;color:{{themeAccentColor}};">When</td>
          <td valign="top" style="padding:4px 0;font-family:{{themeBodyFont}};font-size:{{themeBodySize}}px;color:{{themeTextColor}};">{{date}} &bull; {{time}}</td>
        </tr>
        <tr>
          <td width="64" valign="top" style="padding:4px 0;font-family:{{themeBodyFont}};font-size:{{themeBodySize}}px;font-weight:bold;color:{{themeAccentColor}};">Where</td>
          <td valign="top" style="padding:4px 0;font-family:{{themeBodyFont}};font-size:{{themeBodySize}}px;color:{{themeTextColor}};">{{location}}</td>
        </tr>
      </table>
      {{rsvpHtml}}
    </td>
  </tr>
  <tr>
    <td style="padding:0 32px;background-color:{{themeCardBg}};"><table width="100%" cellpadding="0" cellspacing="0" border="0"><tr><td height="1" style="height:1px;background-color:#C6A04C;font-size:0;line-height:0;">&nbsp;</td></tr></table></td>
  </tr>
  <tr>
    <td style="padding:20px 32px 16px;background-color:{{themeCardBg}};font-family:{{themeBodyFont}};font-size:{{themeBodySize}}px;line-height:1.6;color:{{themeTextColor}};">
      {{bodyParagraphs}}
      <p style="margin:0;font-size:13px;color:#586E62;">Questions? Reach out to <a href="mailto:{{contactEmail}}" style="color:{{themeAccentColor}};text-decoration:none;font-weight:bold;">{{contactName}}</a>.</p>
    </td>
  </tr>
  <tr>
    <td align="center" style="padding:12px 32px;background-color:#EEF2EB;border-top:2px solid #C6A04C;">
      <p style="margin:0;font-family:Cambria,Georgia,'Times New Roman',serif;font-size:12px;font-style:italic;color:#586E62;">The Baking Experience, a Skadden Experience Employee Group</p>
    </td>
  </tr>
</table>
</body>
</html>`,
};

const BUILTIN_TEMPLATES = [WINTER_TEMPLATE, INVITE_TEMPLATE];

// One-time, non-destructive upgrades of built-ins that are already stored. A stored
// template is replaced only if its HTML is still byte-identical to the shipped version
// identified by fromHash (sha1); anything the user edited or deleted is left alone.
const BUILTIN_UPGRADES = [
  { marker: 'gingerbread-invite@rsvp', id: 'gingerbread-invite', fromHash: 'f27a57170e41fce7828a88057ee486b8c4a5be43', to: INVITE_TEMPLATE },
];

// ─── CALENDAR (.ics) ──────────────────────────────────────────────────────────
const CALENDAR_PRODID = '-//The Baking Experience//Send//EN';

// Offset (ms) of a time zone from UTC at a given instant.
function tzOffsetMs(utcMs, tz) {
  const parts = new Intl.DateTimeFormat('en-US', {
    timeZone: tz, hourCycle: 'h23',
    year: 'numeric', month: '2-digit', day: '2-digit',
    hour: '2-digit', minute: '2-digit', second: '2-digit',
  }).formatToParts(new Date(utcMs));
  const p = Object.fromEntries(parts.map(x => [x.type, x.value]));
  return Date.UTC(+p.year, +p.month - 1, +p.day, +p.hour, +p.minute, +p.second) - utcMs;
}

// "2026-12-15T13:00" wall-clock time in `tz` -> UTC milliseconds (null if malformed).
function localToUtcMs(local, tz) {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})/.exec(String(local || ''));
  if (!m) return null;
  const asUtc = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5]);
  let guess = asUtc - tzOffsetMs(asUtc, tz);
  guess = asUtc - tzOffsetMs(guess, tz);
  return guess;
}

function icsUtc(ms) {
  return new Date(ms).toISOString().replace(/[-:]/g, '').replace(/\.\d{3}/, '');
}

function icsEscape(str) {
  return String(str || '')
    .replace(/\\/g, '\\\\').replace(/;/g, '\\;').replace(/,/g, '\\,')
    .replace(/\r?\n/g, '\\n');
}

// Folds a content line to 75 octets per RFC 5545.
function icsFold(line) {
  const out = [];
  let cur = '';
  let bytes = 0;
  for (const ch of line) {
    const b = Buffer.byteLength(ch);
    if (bytes + b > (out.length ? 74 : 75)) { out.push(cur); cur = ''; bytes = 0; }
    cur += ch;
    bytes += b;
  }
  out.push(cur);
  return out.join('\r\n ');
}

// method: 'PUBLISH' (plain add-to-calendar file) or 'REQUEST' (a real invitation
// to `attendee`, with the sender as organizer). Throws Error with a user-facing message.
function buildIcs(emailData, { method = 'PUBLISH', attendee = null } = {}) {
  const d = emailData || {};
  const tz = d.eventTimezone || 'America/New_York';
  let start, end;
  try {
    start = localToUtcMs(d.eventStart, tz);
    end = localToUtcMs(d.eventEnd, tz);
  } catch {
    throw new Error(`Unknown time zone: ${tz}`);
  }
  if (start == null || end == null) throw new Error('Set a start and end time in the Calendar Invite section.');
  if (end <= start) throw new Error('The end time must be after the start time.');

  const summary = d.title || d.subject || 'Event';
  const location = String(d.location || '').split('|').map(x => x.trim()).filter(Boolean).join(', ');
  const paragraphs = (Array.isArray(d.bodyParagraphs) ? d.bodyParagraphs : []).filter(x => x && x.trim());
  const descParts = [...paragraphs];
  if (d.contactName || d.contactEmail) {
    descParts.push(`Questions? Contact ${[d.contactName, d.contactEmail && `<${d.contactEmail}>`].filter(Boolean).join(' ')}.`);
  }
  const rsvp = isHttpUrl(d.rsvpLink) ? String(d.rsvpLink).trim() : '';
  if (rsvp) descParts.push(`RSVP on the website: ${rsvp}`);
  const organizerEmail = d.fromAddress || 'onboarding@resend.dev';
  const domain = organizerEmail.split('@')[1] || 'send.local';
  const uid = createHash('sha1').update(`${summary}|${start}`).digest('hex') + '@' + domain;

  const lines = [
    'BEGIN:VCALENDAR',
    'VERSION:2.0',
    `PRODID:${CALENDAR_PRODID}`,
    'CALSCALE:GREGORIAN',
    `METHOD:${method}`,
    'BEGIN:VEVENT',
    `UID:${uid}`,
    `DTSTAMP:${icsUtc(Date.now())}`,
    `DTSTART:${icsUtc(start)}`,
    `DTEND:${icsUtc(end)}`,
    `SUMMARY:${icsEscape(summary)}`,
  ];
  if (location) lines.push(`LOCATION:${icsEscape(location)}`);
  if (descParts.length) lines.push(`DESCRIPTION:${icsEscape(descParts.join('\n\n'))}`);
  if (rsvp) lines.push(`URL:${rsvp}`);
  if (method === 'REQUEST') {
    const cn = d.fromName ? `;CN=${icsEscape(d.fromName).replace(/:/g, '')}` : '';
    lines.push(`ORGANIZER${cn}:mailto:${organizerEmail}`);
    if (attendee) lines.push(`ATTENDEE;ROLE=REQ-PARTICIPANT;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:${attendee}`);
  }
  lines.push('SEQUENCE:0', 'STATUS:CONFIRMED', 'TRANSP:OPAQUE', 'END:VEVENT', 'END:VCALENDAR');
  return lines.map(icsFold).join('\r\n') + '\r\n';
}

app.post('/api/ics', (req, res) => {
  try {
    const ics = buildIcs(req.body.emailData, { method: 'PUBLISH' });
    res.set('Content-Type', 'text/calendar; charset=UTF-8');
    res.send(ics);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// ─── TEMPLATE ROUTES ──────────────────────────────────────────────────────────
// 'email' templates are regular emails; 'invite' templates also get the Calendar Invite
// fields (start/end/time zone) and can attach an .ics when sending.
const TEMPLATE_KINDS = ['email', 'invite'];
function templateKind(t) {
  if (t && TEMPLATE_KINDS.includes(t.kind)) return t.kind;
  return t && t.id === 'gingerbread-invite' ? 'invite' : 'email';
}

app.get('/api/templates', (req, res) => {
  const templates = readTemplates();
  res.json(templates.map(t => ({ id: t.id, name: t.name, html: t.html, theme: mergeTheme(t.theme), kind: templateKind(t) })));
});

app.get('/api/templates/:id', (req, res) => {
  const t = readTemplates().find(t => t.id === req.params.id);
  if (!t) return res.status(404).json({ error: 'Not found' });
  res.json({ ...t, theme: mergeTheme(t.theme), kind: templateKind(t) });
});

app.post('/api/templates', (req, res) => {
  const { name, html, theme, kind } = req.body;
  if (!name || !html) return res.status(400).json({ error: 'name and html required' });
  const templates = readTemplates();
  const t = { id: randomUUID(), name, html, theme: mergeTheme(theme), kind: TEMPLATE_KINDS.includes(kind) ? kind : 'email' };
  templates.push(t);
  writeTemplates(templates);
  res.json(t);
});

app.put('/api/templates/:id', (req, res) => {
  const templates = readTemplates();
  const i = templates.findIndex(t => t.id === req.params.id);
  if (i === -1) return res.status(404).json({ error: 'Not found' });
  if (req.body.name !== undefined) templates[i].name = req.body.name;
  if (req.body.html !== undefined) templates[i].html = req.body.html;
  if (req.body.theme !== undefined) templates[i].theme = mergeTheme(req.body.theme);
  if (TEMPLATE_KINDS.includes(req.body.kind)) templates[i].kind = req.body.kind;
  writeTemplates(templates);
  res.json(templates[i]);
});

app.delete('/api/templates/:id', (req, res) => {
  let templates = readTemplates();
  if (templates.length === 1) return res.status(400).json({ error: 'Cannot delete the last template' });
  const before = templates.length;
  templates = templates.filter(t => t.id !== req.params.id);
  if (templates.length === before) return res.status(404).json({ error: 'Not found' });
  writeTemplates(templates);
  res.json({ ok: true });
});

// Replaces the entire template list, e.g. from a previously exported/edited JSON file.
app.post('/api/templates/import', (req, res) => {
  const incoming = req.body.templates;
  if (!Array.isArray(incoming) || incoming.length === 0) {
    return res.status(400).json({ error: 'templates must be a non-empty array' });
  }
  for (const t of incoming) {
    if (!t || typeof t !== 'object' || !t.name || !t.html) {
      return res.status(400).json({ error: 'Each template needs a name and html' });
    }
  }
  const templates = incoming.map(t => ({
    id: t.id || randomUUID(),
    name: t.name,
    html: t.html,
    theme: mergeTheme(t.theme),
    kind: templateKind(t),
  }));
  writeTemplates(templates);
  res.json(templates);
});

// ─── DRAFTS ───────────────────────────────────────────────────────────────────
app.get('/api/drafts', (req, res) => {
  res.json(readDrafts());
});

app.get('/api/drafts/:id', (req, res) => {
  const d = readDrafts().find(d => d.id === req.params.id);
  if (!d) return res.status(404).json({ error: 'Not found' });
  res.json(d);
});

app.post('/api/drafts', (req, res) => {
  const { name, templateId, emailData, recipients } = req.body;
  if (!name) return res.status(400).json({ error: 'name required' });
  const drafts = readDrafts();
  const d = {
    id: randomUUID(),
    name,
    savedAt: new Date().toISOString(),
    templateId: templateId || null,
    emailData: emailData || {},
    recipients: Array.isArray(recipients) ? recipients : [],
  };
  drafts.unshift(d);
  writeDrafts(drafts);
  res.json(d);
});

app.put('/api/drafts/:id', (req, res) => {
  const drafts = readDrafts();
  const i = drafts.findIndex(d => d.id === req.params.id);
  if (i === -1) return res.status(404).json({ error: 'Not found' });
  const { name, templateId, emailData, recipients } = req.body;
  if (name !== undefined) drafts[i].name = name;
  if (templateId !== undefined) drafts[i].templateId = templateId;
  if (emailData !== undefined) drafts[i].emailData = emailData;
  if (recipients !== undefined) drafts[i].recipients = recipients;
  drafts[i].savedAt = new Date().toISOString();
  writeDrafts(drafts);
  res.json(drafts[i]);
});

app.delete('/api/drafts/:id', (req, res) => {
  let drafts = readDrafts();
  const before = drafts.length;
  drafts = drafts.filter(d => d.id !== req.params.id);
  if (drafts.length === before) return res.status(404).json({ error: 'Not found' });
  writeDrafts(drafts);
  res.json({ ok: true });
});

// ─── PREVIEW ──────────────────────────────────────────────────────────────────
// Accepts either { templateId, emailData } or { templateHtml, emailData }
app.post('/api/preview', (req, res) => {
  const { templateId, templateHtml, emailData, theme } = req.body;
  let html, baseTheme;
  if (templateHtml) {
    html = templateHtml;
    baseTheme = THEME_DEFAULTS;
  } else {
    const templates = readTemplates();
    const t = templates.find(t => t.id === templateId) || templates[0];
    if (!t) return res.status(404).send('No template found');
    html = t.html;
    baseTheme = t.theme;
  }
  const effectiveTheme = mergeTheme({ ...mergeTheme(baseTheme), ...(theme || {}) });
  res.send(renderTemplate(html, emailData || {}, effectiveTheme));
});

// ─── CSV PARSING ──────────────────────────────────────────────────────────────
app.post('/api/parse-csv', upload.single('csv'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file uploaded' });
  const text = req.file.buffer.toString('utf8');
  const emails = [...new Set(text.match(/[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}/g) || [])];
  res.json({ emails });
});

// ─── SEND ─────────────────────────────────────────────────────────────────────
app.post('/api/send', async (req, res) => {
  const { templateId, emailData, recipients, apiKey } = req.body;
  if (!apiKey) return res.status(400).json({ error: 'Resend API key required' });
  if (!recipients || recipients.length === 0) return res.status(400).json({ error: 'No recipients' });

  const templates = readTemplates();
  const t = templates.find(t => t.id === templateId) || templates[0];
  if (!t) return res.status(404).json({ error: 'Template not found' });

  const resend = new Resend(apiKey);
  const html = renderTemplate(t.html, emailData || {}, t.theme);
  const subject = (emailData && (emailData.subject || emailData.title)) || '(no subject)';
  const fromAddress = (emailData && emailData.fromAddress) || 'onboarding@resend.dev';
  const fromName = emailData && emailData.fromName;
  const from = fromName ? `${fromName} <${fromAddress}>` : fromAddress;
  const replyTo = emailData && emailData.replyTo;

  const attachInvite = !!(emailData && emailData.attachInvite) && templateKind(t) === 'invite';
  if (attachInvite) {
    try { buildIcs(emailData, { method: 'REQUEST', attendee: recipients[0] }); }
    catch (err) { return res.status(400).json({ error: err.message }); }
  }

  const errors = [];
  const sent = [];

  for (const to of recipients) {
    try {
      const msg = { from, to, subject, html };
      if (replyTo) msg.reply_to = replyTo;
      if (attachInvite) {
        msg.attachments = [{
          filename: 'invite.ics',
          content: Buffer.from(buildIcs(emailData, { method: 'REQUEST', attendee: to })),
          contentType: 'text/calendar; charset=UTF-8; method=REQUEST',
        }];
      }
      const result = await resend.emails.send(msg);
      if (result.error) {
        errors.push({ to, error: result.error.message });
      } else {
        sent.push(to);
      }
    } catch (err) {
      errors.push({ to, error: err.message });
    }
  }

  const history = readHistory();
  history.unshift({
    id: Date.now(),
    sentAt: new Date().toISOString(),
    subject,
    templateName: t.name,
    recipientCount: sent.length,
    recipients: sent,
    errors,
  });
  writeHistory(history.slice(0, 100));

  res.json({ sent: sent.length, errors, total: recipients.length });
});

// ─── HISTORY ─────────────────────────────────────────────────────────────────
app.get('/api/history', (req, res) => {
  res.json(readHistory());
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`));
