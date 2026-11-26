// Kullanıcı dizini: kimlik doğrulama, kayıt ve şifre sıfırlama.
// Prototipte kullanıcılar data/users.json dosyasında tutulur.
// Canlıda bu dosya yerine BİDB'nin LDAP/AD'si veya veritabanı kullanılacak.

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');

const DATA_DIR = path.join(__dirname, '..', 'data');
const DATA_FILE = path.join(DATA_DIR, 'users.json');

// Kayıt olabilecek e-posta alan adları (VARSAYIM: gerçek alan adlarını Bilgi İşlem'den teyit edin)
const STUDENT_DOMAIN = process.env.STUDENT_DOMAIN || 'ogr.selcuk.edu.tr';
const STAFF_DOMAIN = process.env.STAFF_DOMAIN || 'selcuk.edu.tr';

const DEMO_PASSWORD = 'Demo.Selcuk#2026';

function seed() {
  const hash = bcrypt.hashSync(DEMO_PASSWORD, 10);
  return [
    { username: 'ogrenci1', email: 'ogrenci1@ogr.selcuk.edu.tr', passwordHash: hash, fullName: 'Ali Veli', role: 'student', studentNo: '210101001', faculty: 'Teknoloji Fakültesi' },
    { username: 'personel1', email: 'personel1@selcuk.edu.tr', passwordHash: hash, fullName: 'Ayşe Yılmaz', role: 'staff', staffNo: 'P-4521', faculty: 'Bilgi İşlem Daire Başkanlığı' },
    { username: 'akademisyen1', email: 'akademisyen1@selcuk.edu.tr', passwordHash: hash, fullName: 'Dr. Mehmet Kaya', role: 'academic', staffNo: 'A-1034', faculty: 'Teknoloji Fakültesi' },
    { username: 'admin1', email: 'admin1@selcuk.edu.tr', passwordHash: hash, fullName: 'Sistem Yöneticisi', role: 'admin', staffNo: 'Y-0001', faculty: 'Bilgi İşlem Daire Başkanlığı' }
  ];
}

let users;
function load() {
  try {
    users = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  } catch {
    users = seed();
    save();
  }
}
function save() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(DATA_FILE, JSON.stringify(users, null, 2));
}
load();

const safe = u => { const { passwordHash, ...rest } = u; return rest; };
const norm = s => String(s || '').trim().toLowerCase();
const findUser = id => users.find(u => u.username.toLowerCase() === norm(id) || u.email.toLowerCase() === norm(id));

function validatePassword(pw) {
  if (typeof pw !== 'string' || pw.length < 8) return 'Şifre en az 8 karakter olmalı.';
  if (!/[a-z]/.test(pw) || !/[A-Z]/.test(pw) || !/\d/.test(pw)) return 'Şifre büyük harf, küçük harf ve rakam içermeli.';
  return null;
}

// --- Giriş ---
async function ldapAuthenticate(username, password) {
  throw new Error('LDAP henüz yapılandırılmadı. Bilgi İşlem\'den bağlantı bilgilerini alın.');
}

async function authenticate(identifier, password) {
  if (process.env.DIRECTORY === 'ldap') return ldapAuthenticate(identifier, password);
  const u = findUser(identifier);
  // Kullanıcı yoksa bile aynı süreyi harca (kullanıcı varlığı süre farkından anlaşılmasın)
  const hash = u ? u.passwordHash : bcrypt.hashSync('x', 10);
  const ok = await bcrypt.compare(String(password), hash);
  return u && ok ? safe(u) : null;
}

// --- Kayıt ---
// Roller. "admin" kayıt formundan ASLA seçilemez; sadece sunucu tarafında elle verilir.
// NOT: Canlıda rol kullanıcının beyanına göre değil, Öğrenci İşleri / Personel Daire Başkanlığı
// sisteminden gelen kayda göre belirlenmelidir. Burada sadece prototip için seçtiriyoruz.
const ROLES = ['student', 'academic', 'staff', 'admin'];

async function register({ fullName, email, username, password, role: wantedRole }) {
  fullName = String(fullName || '').trim();
  email = norm(email);
  username = norm(username);

  if (fullName.length < 3) return { error: 'Ad soyad en az 3 karakter olmalı.' };
  if (!/^[a-z0-9._-]{3,30}$/.test(username)) return { error: 'Kullanıcı adı 3-30 karakter olmalı (harf, rakam, . _ -).' };
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return { error: 'Geçerli bir e-posta girin.' };

  const domain = email.split('@')[1];
  let role;
  if (domain === STUDENT_DOMAIN) role = 'student';
  else if (domain === STAFF_DOMAIN) role = wantedRole === 'academic' ? 'academic' : 'staff';
  else return { error: `Sadece @${STUDENT_DOMAIN} veya @${STAFF_DOMAIN} adresiyle kayıt olunabilir.` };

  const pwErr = validatePassword(password);
  if (pwErr) return { error: pwErr };

  if (users.some(u => u.username.toLowerCase() === username)) return { error: 'Bu kullanıcı adı kullanılıyor.' };
  if (users.some(u => u.email.toLowerCase() === email)) return { error: 'Bu e-posta ile zaten kayıt var.' };

  users.push({ username, email, passwordHash: await bcrypt.hash(password, 10), fullName, role, faculty: '' });
  save();
  return { ok: true };
}

// --- Şifre sıfırlama ---
// Ham token kullanıcıya gider; sunucuda sadece hash'i tutulur. 30 dk geçerli, tek kullanımlık.
const resetTokens = new Map(); // sha256(token) -> { username, exp }
const sha = t => crypto.createHash('sha256').update(t).digest('hex');

function createResetToken(identifier) {
  const u = findUser(identifier);
  if (!u) return null;
  const token = crypto.randomBytes(32).toString('base64url');
  resetTokens.set(sha(token), { username: u.username, exp: Date.now() + 30 * 60 * 1000 });
  return { token, email: u.email };
}

async function resetPassword(token, newPassword) {
  const pwErr = validatePassword(newPassword);
  if (pwErr) return { error: pwErr };
  const key = sha(String(token || ''));
  const entry = resetTokens.get(key);
  resetTokens.delete(key);
  if (!entry || entry.exp < Date.now()) return { error: 'Bağlantı geçersiz veya süresi dolmuş. Yeniden isteyin.' };
  const u = users.find(x => x.username === entry.username);
  if (!u) return { error: 'Kullanıcı bulunamadı.' };
  u.passwordHash = await bcrypt.hash(newPassword, 10);
  save();
  return { ok: true };
}

setInterval(() => { const n = Date.now(); for (const [k, v] of resetTokens) if (v.exp < n) resetTokens.delete(k); }, 60 * 1000);

module.exports = { authenticate, register, createResetToken, resetPassword, DEMO_PASSWORD, ROLES };