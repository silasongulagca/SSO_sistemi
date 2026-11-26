const nodemailer = require('nodemailer');
const config = require('../config');

let transporter = null;
if (config.mail.mode === 'smtp') {
  transporter = nodemailer.createTransport({
    host: config.mail.host,
    port: config.mail.port,
    secure: config.mail.secure,
    auth: config.mail.user ? { user: config.mail.user, pass: config.mail.pass } : undefined
  });
}

async function sendResetEmail(to, link) {
  if (config.mail.mode !== 'smtp' || !transporter) {
    console.log('[MAIL-DEV] Şifre sıfırlama bağlantısı ->', to, link);
    return { devLink: config.isProd ? undefined : link };
  }

  await transporter.sendMail({
    from: config.mail.from,
    to,
    subject: 'Selçuk Tek Şifre – Şifre Sıfırlama Talebi',
    text: `Merhaba,\n\nŞifrenizi sıfırlamak için aşağıdaki bağlantıya tıklayın (30 dakika geçerlidir):\n${link}\n\nBu talebi siz yapmadıysanız dikkate almayın.`,
    html: `<p>Merhaba,</p><p>Şifrenizi sıfırlamak için aşağıdaki bağlantıya tıklayın (30 dakika geçerlidir):</p><p><a href="${link}">${link}</a></p>`
  });
  return {};
}

module.exports = { sendResetEmail };