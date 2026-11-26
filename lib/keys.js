const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const config = require('../config');

const PRIV_PATH = path.join(config.keysDir, 'private.pem');
const PUB_PATH = path.join(config.keysDir, 'public.pem');
const KID = 'selcuk-sso-2026-1';

function loadOrCreateKeys() {
  fs.mkdirSync(config.keysDir, { recursive: true });

  if (fs.existsSync(PRIV_PATH) && fs.existsSync(PUB_PATH)) {
    const privateKey = crypto.createPrivateKey(fs.readFileSync(PRIV_PATH, 'utf8'));
    const publicKey = crypto.createPublicKey(fs.readFileSync(PUB_PATH, 'utf8'));
    return { privateKey, publicKey, kid: KID };
  }

  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  fs.writeFileSync(PRIV_PATH, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  fs.writeFileSync(PUB_PATH, publicKey.export({ type: 'spki', format: 'pem' }));
  console.log('[KEYS] Yeni RS256 anahtar çifti oluşturuldu:', config.keysDir);

  return { privateKey, publicKey, kid: KID };
}

module.exports = loadOrCreateKeys();