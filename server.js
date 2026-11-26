const express = require('express');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const path = require('path');
const config = require('./config');
const { privateKey, publicKey, kid } = require('./lib/keys');
const apps = require('./apps.json');
const dir = require('./lib/directory');
const mailer = require('./lib/mailer');

const app = express();
if (config.isProd) app.set('trust proxy', 1);
app.use(express.json());
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

// --- Hız Sınırı ---
const hits = new Map();
function rateLimit(key, max, windowMs = 15 * 60 * 1000) {
  const now = Date.now();
  const rec = (hits.get(key) || []).filter(t => now - t < windowMs);
  rec.push(now);
  hits.set(key, rec);
  return rec.length > max;
}
const failed = new Map();
function tooManyFailures(key) {
  const now = Date.now();
  const rec = (failed.get(key) || []).filter(t => now - t < 15 * 60 * 1000);
  failed.set(key, rec);
  return rec.length >= 5;
}

function signSession(user) {
  return jwt.sign(
    { sub: user.username, name: user.fullName, email: user.email, role: user.role, no: user.studentNo || user.staffNo, unit: user.faculty },
    privateKey,
    { algorithm: 'RS256', keyid: kid, issuer: config.issuer, expiresIn: `${config.sessionMinutes}m` }
  );
}

function verifySession(token) {
  return jwt.verify(token, publicKey, { algorithms: ['RS256'], issuer: config.issuer });
}

function requireAuth(req, res, next) {
  const token = req.cookies.sso_session;
  if (!token) return res.status(401).json({ error: 'giris_gerekli' });
  try {
    req.user = verifySession(token);
    next();
  } catch {
    res.status(401).json({ error: 'oturum_gecersiz' });
  }
}

function audit(event, data) {
  console.log(JSON.stringify({ t: new Date().toISOString(), event, ...data }));
}

app.get('/api/apps', requireAuth, (req, res) => {
  res.json(
    apps
      .filter(a => canSee(req.user, a))
      .map(({ id, name, desc, icon, sso }) => ({
        id,
        name,
        desc: desc || '',
        icon,
        sso: sso !== false
      }))
  );
});

// ================= KİMLİK İŞLEMLERİ =================
app.post('/api/login', async (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) return res.status(400).json({ error: 'eksik_bilgi' });
  const key = `${req.ip}|${String(username).toLowerCase()}`;
  if (tooManyFailures(key)) return res.status(429).json({ error: 'cok_fazla_deneme' });
  try {
    const user = await dir.authenticate(String(username).trim(), String(password));
    if (!user) {
      failed.get(key).push(Date.now());
      audit('login_failed', { username, ip: req.ip });
      return res.status(401).json({ error: 'hatali_giris' });
    }
    failed.delete(key);
    res.cookie('sso_session', signSession(user), {
      httpOnly: true, sameSite: 'lax', secure: config.isProd, maxAge: config.sessionMinutes * 60 * 1000
    });
    audit('login_ok', { username: user.username, ip: req.ip });
    res.json({ user: { name: user.fullName, role: user.role, unit: user.faculty } });
  } catch (e) {
    console.error(e.message);
    res.status(500).json({ error: 'sunucu_hatasi' });
  }
});

app.post('/api/register', async (req, res) => {
  if (rateLimit(`reg|${req.ip}`, 10)) return res.status(429).json({ error: 'cok_fazla_deneme' });
  const r = await dir.register(req.body || {});
  if (r.error) return res.status(400).json({ error: 'kayit_hatasi', message: r.error });
  audit('register', { username: String(req.body.username).toLowerCase(), ip: req.ip });
  res.json({ ok: true });
});

app.post('/api/forgot', async (req, res) => {
  if (rateLimit(`forgot|${req.ip}`, 5)) return res.status(429).json({ error: 'cok_fazla_deneme' });
  const r = dir.createResetToken(String(req.body?.identifier || '').trim());
  const out = { ok: true };
  if (r) {
    const link = `${config.issuer}/?token=${r.token}`;
    audit('reset_requested', { email: r.email, ip: req.ip });
    const mailRes = await mailer.sendResetEmail(r.email, link);
    if (mailRes.devLink) out.devLink = mailRes.devLink;
  }
  res.json(out);
});

app.post('/api/reset', async (req, res) => {
  if (rateLimit(`reset|${req.ip}`, 10)) return res.status(429).json({ error: 'cok_fazla_deneme' });
  const r = await dir.resetPassword(req.body?.token, req.body?.password);
  if (r.error) return res.status(400).json({ error: 'sifirlama_hatasi', message: r.error });
  audit('password_reset', { ip: req.ip });
  res.json({ ok: true });
});

app.post('/api/logout', (req, res) => { res.clearCookie('sso_session'); res.json({ ok: true }); });

app.get('/api/me', requireAuth, (req, res) => {
  const dbUser = dir.getUser(req.user.sub);
  res.json({
    sub: req.user.sub,
    name: dbUser?.fullName || req.user.name,
    email: dbUser?.email || req.user.email || '',
    role: dbUser?.role || req.user.role,
    no: dbUser?.studentNo || dbUser?.staffNo || req.user.no || '',
    unit: dbUser?.faculty || req.user.unit || '',
    exp: req.user.exp,
    mode: config.directory.mode,
    bidbPasswordUrl: config.directory.bidbPasswordUrl
  });
});

app.post('/api/change-password', requireAuth, async (req, res) => {
  const { currentPassword, newPassword } = req.body || {};
  if (!currentPassword || !newPassword) return res.status(400).json({ error: 'eksik_bilgi', message: 'Lütfen tüm alanları doldurun.' });
  const r = await dir.changePassword(req.user.sub, currentPassword, newPassword);
  if (r.error) return res.status(400).json({ error: 'sifre_hatasi', message: r.error });
  audit('password_changed', { user: req.user.sub, ip: req.ip });
  res.json({ ok: true });
});

app.post('/api/session/extend', requireAuth, (req, res) => {
  const fresh = signSession({
    username: req.user.sub,
    fullName: req.user.name,
    email: req.user.email,
    role: req.user.role,
    studentNo: req.user.no,
    faculty: req.user.unit
  });
  res.cookie('sso_session', fresh, {
    httpOnly: true, sameSite: 'lax', secure: config.isProd, maxAge: config.sessionMinutes * 60 * 1000
  });
  const decoded = verifySession(fresh);
  res.json({ ok: true, exp: decoded.exp });
});

// ================= UYGULAMALAR & OAUTH2 =================
const canSee = (user, a) => user.role === 'admin' || a.roles.includes(user.role);
const codes = new Map();

app.get('/api/apps', requireAuth, (req, res) => {
  res.json(apps.filter(a => canSee(req.user, a)).map(({ id, name, icon }) => ({ id, name, icon })));
});

app.post('/api/launch', requireAuth, (req, res) => {
  const target = apps.find(a => a.id === req.body?.appId && canSee(req.user, a));
  if (!target) return res.status(404).json({ error: 'uygulama_yok' });
  if (target.sso === false) {
    audit('launch_external', { user: req.user.sub, app: target.id });
    return res.json({ redirect: target.url, external: true });
  }
  const code = crypto.randomBytes(32).toString('base64url');
  codes.set(code, { user: req.user, clientId: target.client_id, exp: Date.now() + 60 * 1000 });
  const sep = target.url.includes('?') ? '&' : '?';
  audit('launch', { user: req.user.sub, app: target.id });
  res.json({ redirect: `${target.url}${sep}code=${code}` });
});

app.get('/authorize', (req, res) => {
  const { client_id, state } = req.query;
  const target = apps.find(a => a.client_id === client_id && a.sso !== false);
  if (!target) return res.status(400).send('Geçersiz veya SSO desteklemeyen uygulama (client_id).');

  let ssoUser = null;
  try { ssoUser = verifySession(req.cookies.sso_session); } catch {}
  if (!ssoUser) {
    return res.redirect(`/?next=${encodeURIComponent(req.originalUrl)}`);
  }
  if (!canSee(ssoUser, target)) return res.status(403).send('Bu uygulamaya erişim yetkiniz bulunmuyor.');

  const code = crypto.randomBytes(32).toString('base64url');
  codes.set(code, { user: ssoUser, clientId: target.client_id, exp: Date.now() + 60 * 1000 });
  const url = new URL(target.url, config.issuer);
  url.searchParams.set('code', code);
  if (state) url.searchParams.set('state', String(state));
  audit('authorize_redirect', { user: ssoUser.sub, app: target.id });
  res.redirect(url.toString());
});

app.post('/api/token', (req, res) => {
  const { client_id, client_secret, code } = req.body || {};
  const client = apps.find(a => a.client_id === client_id && a.client_secret === client_secret);
  if (!client) return res.status(401).json({ error: 'gecersiz_istemci' });
  const entry = codes.get(code);
  codes.delete(code);
  if (!entry || entry.exp < Date.now() || entry.clientId !== client_id) {
    return res.status(400).json({ error: 'gecersiz_veya_suresi_dolmus_kod' });
  }
  const u = entry.user;
  const idToken = jwt.sign(
    { sub: u.sub, name: u.name, role: u.role, no: u.no, unit: u.unit },
    privateKey,
    { algorithm: 'RS256', keyid: kid, issuer: config.issuer, audience: client_id, expiresIn: '10m' }
  );
  res.json({ id_token: idToken, user: { id: u.sub, name: u.name, role: u.role, no: u.no, unit: u.unit } });
});

app.get('/.well-known/jwks.json', (req, res) => {
  const jwk = publicKey.export({ format: 'jwk' });
  res.json({ keys: [{ ...jwk, kid, alg: 'RS256', use: 'sig' }] });
});

// ================= DEMO UYGULAMA =================
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
function demoUser(req, target) {
  try {
    return jwt.verify(req.cookies['demo_' + target.id], publicKey, {
      algorithms: ['RS256'], issuer: config.issuer, audience: target.client_id
    });
  } catch { return null; }
}

app.get('/demo/:appId/me', (req, res) => {
  const target = apps.find(a => a.id === req.params.appId);
  const u = target && demoUser(req, target);
  if (!u) return res.status(401).json({ error: 'oturum_yok' });
  res.json({ sub: u.sub, name: u.name, role: u.role, no: u.no, unit: u.unit });
});

app.post('/demo/:appId/pass', (req, res) => {
  const target = apps.find(a => a.id === req.params.appId);
  const u = target && demoUser(req, target);
  if (!u) return res.status(401).json({ error: 'oturum_yok' });
  audit('turnike_pass', { user: u.sub, app: target.id });
  res.json({ ok: true, at: new Date().toISOString() });
});

app.get('/demo/:appId', async (req, res) => {
  const target = apps.find(a => a.id === req.params.appId);
  if (!target) return res.status(404).send('Uygulama bulunamadı');
  const { code } = req.query;
  if (!code) {
    if (target.id === 'turnike' && demoUser(req, target)) return res.redirect('/turnike.html');
    try {
      const ssoUser = verifySession(req.cookies.sso_session);
      if (ssoUser && canSee(ssoUser, target)) {
        const autoCode = crypto.randomBytes(32).toString('base64url');
        codes.set(autoCode, { user: ssoUser, clientId: target.client_id, exp: Date.now() + 60 * 1000 });
        return res.redirect(`/demo/${target.id}?code=${autoCode}`);
      }
    } catch {}
    return res.redirect(`/?next=${encodeURIComponent('/demo/' + target.id)}`);
  }
  try {
    const r = await fetch(`http://localhost:${config.port}/api/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ client_id: target.client_id, client_secret: target.client_secret, code })
    });
    const data = await r.json();
    if (!r.ok) return res.status(401).send('Giriş reddedildi: ' + esc(data.error));
    const u = data.user;
    res.cookie('demo_' + target.id, data.id_token, {
      httpOnly: true, sameSite: 'lax', secure: config.isProd, maxAge: 10 * 60 * 1000
    });
    if (target.id === 'turnike') return res.redirect('/turnike.html');
    res.send(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
      <body style="font-family:system-ui;max-width:480px;margin:40px auto;padding:0 16px">
      <h2>${target.icon} ${esc(target.name)}</h2>
      <p>✅ Otomatik giriş yapıldı (şifre sorulmadı).</p>
      <p><b>${esc(u.name)}</b><br>${esc(u.unit || '')}<br>Rol: ${esc(u.role)} · No: ${esc(u.no || '-')}</p>
      <p><a href="/portal.html">← Menüye dön</a></p></body>`);
  } catch {
    res.status(500).send('Token servisine ulaşılamadı');
  }
});

setInterval(() => { const n = Date.now(); for (const [k, v] of codes) if (v.exp < n) codes.delete(k); }, 30 * 1000);

app.listen(config.port, () => console.log(`SSO (${config.directory.mode.toUpperCase()}) çalışıyor: ${config.issuer}`));