require('dotenv').config();
const path = require('path');

const IS_PROD = process.env.NODE_ENV === 'production';
const DIRECTORY = (process.env.DIRECTORY || 'json').toLowerCase();

if (IS_PROD && DIRECTORY === 'ldap' && !process.env.LDAP_URL) {
  throw new Error('Canlı LDAP modunda LDAP_URL tanımlanmalıdır.');
}

module.exports = {
  port: Number(process.env.PORT) || 3000,
  isProd: IS_PROD,
  issuer: (process.env.ISSUER || `http://localhost:${process.env.PORT || 3000}`).replace(/\/$/, ''),
  sessionMinutes: Number(process.env.SESSION_MINUTES) || 30,
  keysDir: path.resolve(process.cwd(), process.env.KEYS_DIR || './keys'),
  directory: {
    mode: DIRECTORY,
    studentDomain: process.env.STUDENT_DOMAIN || 'ogr.selcuk.edu.tr',
    staffDomain: process.env.STAFF_DOMAIN || 'selcuk.edu.tr',
    bidbPasswordUrl: process.env.BIDB_PASSWORD_URL || 'https://hesap.selcuk.edu.tr',
    ldap: {
      url: process.env.LDAP_URL || '',
      bindDn: process.env.LDAP_BIND_DN || '',
      bindPassword: process.env.LDAP_BIND_PASSWORD || '',
      baseDn: process.env.LDAP_BASE_DN || '',
      rejectUnauthorized: process.env.LDAP_REJECT_UNAUTHORIZED !== 'false'
    }
  },
  mail: {
    mode: (process.env.MAIL_MODE || 'console').toLowerCase(),
    host: process.env.SMTP_HOST || '',
    port: Number(process.env.SMTP_PORT) || 587,
    secure: process.env.SMTP_SECURE === 'true',
    user: process.env.SMTP_USER || '',
    pass: process.env.SMTP_PASS || '',
    from: process.env.SMTP_FROM || 'noreply@selcuk.edu.tr'
  }
};