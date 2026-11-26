const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const { Client } = require('ldapts');
const config = require('../config');

const DATA_DIR = path.join(__dirname, '..', 'data');
const DATA_FILE = path.join(DATA_DIR, 'users.json');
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

let users = [];
function load() {
  try { users = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')); }
  catch { users = seed(); save(); }
}
function save() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(DATA_FILE, JSON.stringify(users, null, 2));
}
if (config.directory.mode !== 'ldap') load();

const safe = u => { const { passwordHash, ...rest } = u; return rest; };
const norm = s => String(s || '').trim().toLowerCase();
const findUser = id => users.find(u => u.username.toLowerCase() === norm(id) || u.email.toLowerCase() === norm(id));

function validatePassword(pw) {
  if (typeof pw !== 'string' || pw.length < 8) return 'Şifre en az 8 karakter olmalı.';
  if (!/[a-z]/.test(pw) || !/[A-Z]/.test(pw) || !/\d/.test(pw)) return 'Şifre büyük harf, küçük harf ve rakam içermeli.';
  return null;
}

function escapeLdapFilter(str) {
  return String(str).replace(/[\\*()\0]/g, c => '\\' + c.charCodeAt(0).toString(16).padStart(2, '0'));
}

async function ldapAuthenticate(identifier, password) {
  const { url, bindDn, bindPassword, baseDn, rejectUnauthorized } = config.directory.ldap;
  const client = new Client({ url, tlsOptions: { rejectUnauthorized } });
  try {
    await client.bind(bindDn, bindPassword);
    const id = escapeLdapFilter(identifier.trim());
    const { searchEntries } = await client.search(baseDn, {
      scope: 'sub',
      filter: `(|(sAMAccountName=${id})(userPrincipalName=${id})(mail=${id}))`,
      attributes: ['dn', 'sAMAccountName', 'mail', 'displayName', 'department', 'employeeID', 'title']
    });
    if (!searchEntries.length) return null;

    const entry = searchEntries[0];
    await client.bind(entry.dn, password);

    const mail = String(entry.mail || '').toLowerCase();
    const isStudent = mail.endsWith(`@${config.directory.studentDomain}`);
    const title = String(entry.title || '').toLowerCase();
    let role = 'staff';
    if (isStudent) role = 'student';
    else if (/(prof|doç|dr\.|öğr\.|araş\.)/i.test(title)) role = 'academic';

    return {
      username: String(entry.sAMAccountName || identifier).toLowerCase(),
      email: mail,
      fullName: String(entry.displayName || entry.sAMAccountName),
      role,
      faculty: String(entry.department || ''),
      ...(isStudent ? { studentNo: String(entry.employeeID || '') } : { staffNo: String(entry.employeeID || '') })
    };
  } catch {
    return null;
  } finally {
    await client.unbind().catch(() => {});
  }
}

async function authenticate(identifier, password) {
  if (config.directory.mode === 'ldap') return ldapAuthenticate(identifier, password);
  const u = findUser(identifier);
  const hash = u ? u.passwordHash : bcrypt.hashSync('x', 10);
  const ok = await bcrypt.compare(String(password), hash);
  return u && ok ? safe(u) : null;
}

async function register({ fullName, email, username, password, role: wantedRole, faculty, no }) {
  if (config.directory.mode === 'ldap') {
    return { error: 'Kurumsal hesaplar Bilgi İşlem Daire Başkanlığı tarafından otomatik tanımlanır.' };
  }
  fullName = String(fullName || '').trim();
  email = norm(email);
  username = norm(username);
  faculty = String(faculty || '').trim();
  no = String(no || '').trim();

  if (fullName.length < 3) return { error: 'Ad soyad en az 3 karakter olmalı.' };
  if (!/^[a-z0-9._-]{3,30}$/.test(username)) return { error: 'Kullanıcı adı 3-30 karakter olmalı (harf, rakam, . _ -).' };
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return { error: 'Geçerli bir e-posta girin.' };

  const domain = email.split('@')[1];
  let role;
  if (domain === config.directory.studentDomain) role = 'student';
  else if (domain === config.directory.staffDomain) role = wantedRole === 'academic' ? 'academic' : 'staff';
  else return { error: `Sadece @${config.directory.studentDomain} veya @${config.directory.staffDomain} adresiyle kayıt olunabilir.` };

  const pwErr = validatePassword(password);
  if (pwErr) return { error: pwErr };
  if (users.some(u => u.username.toLowerCase() === username)) return { error: 'Bu kullanıcı adı kullanılıyor.' };
  if (users.some(u => u.email.toLowerCase() === email)) return { error: 'Bu e-posta ile zaten kayıt var.' };

  const newUser = {
    username, email, passwordHash: await bcrypt.hash(password, 10), fullName, role, faculty,
    ...(role === 'student' ? { studentNo: no } : { staffNo: no })
  };
  users.push(newUser);
  save();
  return { ok: true };
}

const resetTokens = new Map();
const sha = t => crypto.createHash('sha256').update(t).digest('hex');

function createResetToken(identifier) {
  if (config.directory.mode === 'ldap') return null;
  const u = findUser(identifier);
  if (!u) return null;
  const token = crypto.randomBytes(32).toString('base64url');
  resetTokens.set(sha(token), { username: u.username, exp: Date.now() + 30 * 60 * 1000 });
  return { token, email: u.email };
}

async function resetPassword(token, newPassword) {
  if (config.directory.mode === 'ldap') {
    return { error: 'Kurumsal şifre işlemleri Bilgi İşlem şifre portalı üzerinden yapılır.' };
  }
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

function getUser(username) {
  if (config.directory.mode === 'ldap') return null;
  const u = findUser(username);
  return u ? safe(u) : null;
}

async function changePassword(username, currentPassword, newPassword) {
  if (config.directory.mode === 'ldap') {
    return { error: 'Kurumsal şifre değişikliği Bilgi İşlem şifre portalı üzerinden yapılır.' };
  }
  const u = findUser(username);
  if (!u) return { error: 'Kullanıcı bulunamadı.' };
  const ok = await bcrypt.compare(String(currentPassword || ''), u.passwordHash);
  if (!ok) return { error: 'Mevcut şifreniz hatalı.' };
  const pwErr = validatePassword(newPassword);
  if (pwErr) return { error: pwErr };
  u.passwordHash = await bcrypt.hash(newPassword, 10);
  save();
  return { ok: true };
}

module.exports = { authenticate, register, createResetToken, resetPassword, getUser, changePassword, DEMO_PASSWORD };