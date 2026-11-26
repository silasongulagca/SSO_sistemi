const express = require('express');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const path = require('path');
const apps = require('./apps.json');
const dir = require('./lib/directory');

const PORT = process.env.PORT || 3000;
const ISSUER = process.env.ISSUER || `http://localhost:${PORT}`;
const IS_PROD = process.env.NODE_ENV === 'production';
const SESSION_MIN = 30;

// İmza anahtarı (RS256). Canlıda dosyadan/KMS'ten okunmalı; şimdilik her açılışta yeniden üretilir
// (sunucu yeniden başlayınca herkes çıkış yapmış olur).
const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const KID = 'selcuk-sso-1';

const app = express();
app.use(express.json());
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

// --- Basit hız sınırı. Canlıda Redis kullanın. ---
const hits = new Map();
function rateLimit(key, max, windowMs = 15 * 60 * 1000) {
  const now = Date.now();
  const rec = (hits.get(key) || []).filter(t => now - t < windowMs);
  rec.push(now);
  hits.set(key, rec);
  return rec.length > max;
}
// Giriş için: sadece HATALI denemeler sayılır
const failed = new Map();
function tooManyFailures(key) {
  const now = Date.now();
  const rec = (failed.get(key) || []).filter(t => now - t < 15 * 60 * 1000);
  failed.set(key, rec);
  return rec.length >= 5;
}

function signSession(user) {
  return jwt.sign(
    { sub: user.username, name: user.fullName, role: user.role, no: user.studentNo || user.staffNo, unit: user.faculty },
    privateKey,
    { algorithm: 'RS256', keyid: KID, issuer: ISSUER, expiresIn: `${SESSION_MIN}m` }
  );
}
function requireAuth(req, res, next) {
  const token = req.cookies.sso_session;
  if (!token) return res.status(401).json({ error: 'giris_gerekli' });
  try {
    req.user = jwt.verify(token, publicKey, { algorithms: ['RS256'], issuer: ISSUER });
    next();
  } catch {
    res.status(401).json({ error: 'oturum_gecersiz' });
  }
}
function audit(event, data) {
  // Canlıda log sunucusuna/SIEM'e yazılmalı. Şifre ve token ASLA loglanmaz.
  console.log(JSON.stringify({ t: new Date().toISOString(), event, ...data }));
}

// ================= KİMLİK İŞLEMLERİ =================

// Giriş (kullanıcı adı veya e-posta ile)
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
      httpOnly: true, sameSite: 'lax', secure: IS_PROD, maxAge: SESSION_MIN * 60 * 1000
    });
    audit('login_ok', { username: user.username, ip: req.ip });
    res.json({ user: { name: user.fullName, role: user.role, unit: user.faculty } });
  } catch (e) {
    console.error(e.message);
    res.status(500).json({ error: 'sunucu_hatasi' });
  }
});

// Kayıt ol
app.post('/api/register', async (req, res) => {
  if (rateLimit(`reg|${req.ip}`, 10)) return res.status(429).json({ error: 'cok_fazla_deneme' });
  const r = await dir.register(req.body || {});
  if (r.error) return res.status(400).json({ error: 'kayit_hatasi', message: r.error });
  audit('register', { username: String(req.body.username).toLowerCase(), ip: req.ip });
  res.json({ ok: true });
});

// Şifremi unuttum: kullanıcı var olsa da olmasa da AYNI cevap döner (hesap varlığı sızmasın)
app.post('/api/forgot', (req, res) => {
  if (rateLimit(`forgot|${req.ip}`, 5)) return res.status(429).json({ error: 'cok_fazla_deneme' });
  const r = dir.createResetToken(String(req.body?.identifier || '').trim());
  const out = { ok: true };
  if (r) {
    const link = `${ISSUER}/?token=${r.token}`;
    audit('reset_requested', { email: r.email, ip: req.ip });
    // CANLIDA: bu bağlantı Bilgi İşlem'in e-posta (SMTP) servisiyle r.email adresine gönderilir.
    // Prototipte e-posta yok: bağlantı sunucu konsoluna yazılır ve sadece geliştirme modunda cevaba eklenir.
    console.log('[ŞİFRE SIFIRLAMA BAĞLANTISI]', link);
    if (!IS_PROD) out.devLink = link;
  }
  res.json(out);
});

// Yeni şifre belirle
app.post('/api/reset', async (req, res) => {
  if (rateLimit(`reset|${req.ip}`, 10)) return res.status(429).json({ error: 'cok_fazla_deneme' });
  const r = await dir.resetPassword(req.body?.token, req.body?.password);
  if (r.error) return res.status(400).json({ error: 'sifirlama_hatasi', message: r.error });
  audit('password_reset', { ip: req.ip });
  res.json({ ok: true });
});

app.post('/api/logout', (req, res) => { res.clearCookie('sso_session'); res.json({ ok: true }); });

app.get('/api/me', requireAuth, (req, res) => {
  res.json({ name: req.user.name, role: req.user.role, unit: req.user.unit });
});

// ================= UYGULAMALAR (MENÜ) =================

// Kullanıcının rolü bu uygulamayı görmeye yetiyor mu? (admin hepsini görür)
const canSee = (user, a) => user.role === 'admin' || a.roles.includes(user.role);

// Rolüne göre uygulama listesi
app.get('/api/apps', requireAuth, (req, res) => {
  res.json(apps.filter(a => canSee(req.user, a)).map(({ id, name, icon }) => ({ id, name, icon })));
});

// Uygulamaya geçiş: tek kullanımlık, 60 saniyelik kod
const codes = new Map();
app.post('/api/launch', requireAuth, (req, res) => {
  const target = apps.find(a => a.id === req.body?.appId && canSee(req.user, a));
  if (!target) return res.status(404).json({ error: 'uygulama_yok' });
  // SSO'ya katılmayan dış siteler ("sso": false): sadece siteyi aç, ona kod gönderme.
  if (target.sso === false) {
    audit('launch_external', { user: req.user.sub, app: target.id });
    return res.json({ redirect: target.url });
  }
  const code = crypto.randomBytes(32).toString('base64url');
  codes.set(code, { user: req.user, clientId: target.client_id, exp: Date.now() + 60 * 1000 });
  const sep = target.url.includes('?') ? '&' : '?';
  audit('launch', { user: req.user.sub, app: target.id });
  res.json({ redirect: `${target.url}${sep}code=${code}` });
});

// Arka kanal: uygulamanın SUNUCUSU kodu kullanıcı bilgisine çevirir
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
    { algorithm: 'RS256', keyid: KID, issuer: ISSUER, audience: client_id, expiresIn: '10m' }
  );
  res.json({ id_token: idToken, user: { id: u.sub, name: u.name, role: u.role, no: u.no, unit: u.unit } });
});

// Açık anahtar: uygulamalar imzayı doğrulasın diye
app.get('/.well-known/jwks.json', (req, res) => {
  const jwk = publicKey.export({ format: 'jwk' });
  res.json({ keys: [{ ...jwk, kid: KID, alg: 'RS256', use: 'sig' }] });
});

// ================= DEMO UYGULAMA =================
// Gerçek bir uygulamanın (ör. Yemekhane) yapacağını simüle eder: kodu alır, kullanıcıyı tanır.
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
// Demo uygulamanın kendi oturumu: kod token'a çevrilince id_token çereze konur (10 dk).
// Sayfa yenilenince kod bir daha sorulmaz, çerezdeki imzalı id_token doğrulanır.
function demoUser(req, target) {
  try {
    return jwt.verify(req.cookies['demo_' + target.id], publicKey, {
      algorithms: ['RS256'], issuer: ISSUER, audience: target.client_id
    });
  } catch { return null; }
}
// Turnike sayfası bu uçtan kullanıcı bilgisini alır
app.get('/demo/:appId/me', (req, res) => {
  const target = apps.find(a => a.id === req.params.appId);
  const u = target && demoUser(req, target);
  if (!u) return res.status(401).json({ error: 'oturum_yok' });
  res.json({ sub: u.sub, name: u.name, role: u.role, no: u.no, unit: u.unit });
});
// Turnike geçişi kaydı (şifre/token yazılmaz)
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
    return res.status(401).send('Kod yok. Lütfen menü sayfasından girin.');
  }
  try {
    const r = await fetch(`http://localhost:${PORT}/api/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ client_id: target.client_id, client_secret: target.client_secret, code })
    });
    const data = await r.json();
    if (!r.ok) return res.status(401).send('Giriş reddedildi: ' + esc(data.error));
    const u = data.user;
    res.cookie('demo_' + target.id, data.id_token, {
      httpOnly: true, sameSite: 'lax', secure: IS_PROD, maxAge: 10 * 60 * 1000
    });
    // Turnike: kodu adres çubuğundan kaldırıp kendi sayfasına geç
    if (target.id === 'turnike') return res.redirect('/turnike.html');
    res.send(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
      <body style="font-family:system-ui;max-width:480px;margin:40px auto;padding:0 16px">
      <h2>${target.icon} ${esc(target.name)}</h2>
      <p>✅ Otomatik giriş yapıldı (şifre sorulmadı).</p>
      <p><b>${esc(u.name)}</b><br>${esc(u.unit || '')}<br>Rol: ${esc(u.role)} · No: ${esc(u.no || '-')}</p>
      <p><a href="/portal.html">← Menüye dön</a></p></body>`);
  } catch (e) {
    res.status(500).send('Token servisine ulaşılamadı');
  }
});

setInterval(() => { const n = Date.now(); for (const [k, v] of codes) if (v.exp < n) codes.delete(k); }, 30 * 1000);

app.listen(PORT, () => console.log(`SSO çalışıyor: ${ISSUER}`));