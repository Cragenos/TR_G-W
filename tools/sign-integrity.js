#!/usr/bin/env node
/**
 * Sign integrity.json with an ed25519 key (Node crypto, no dependencies).
 *
 *   node tools/sign-integrity.js --keygen   # create the key pair once
 *   node tools/sign-integrity.js           # (re)sign the manifest
 *
 * The private key is written OUTSIDE the repository
 * (`%USERPROFILE%/.config/tr-g-w/integrity-key.pem` or $HOME/.config/...)
 * and never committed. `integrity.pub` and `integrity.sig` go to the repo, so
 * a received copy can be verified even if both the code and the manifest were
 * replaced: compare the public key with the published one first.
 */
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const MANIFEST = path.join(ROOT, 'integrity.json');
const SIGNATURE = path.join(ROOT, 'integrity.sig');
const PUBLIC_KEY = path.join(ROOT, 'integrity.pub');
const PRIVATE_KEY = path.join(os.homedir(), '.config', 'tr-g-w', 'integrity-key.pem');

/**
 * @param {Buffer|string} data
 * @param {string|Buffer} privateKeyPem
 * @returns {string} base64 signature
 */
function signManifest(data, privateKeyPem) {
  return crypto.sign(null, Buffer.from(data), crypto.createPrivateKey(privateKeyPem)).toString('base64');
}

/**
 * @param {Buffer|string} data
 * @param {string} signature base64
 * @param {string|Buffer} publicKeyPem
 * @returns {boolean}
 */
function verifyManifest(data, signature, publicKeyPem) {
  try {
    return crypto.verify(
      null,
      Buffer.from(data),
      crypto.createPublicKey(publicKeyPem),
      Buffer.from(signature, 'base64'),
    );
  } catch (e) {
    return false;
  }
}

function keygen() {
  if (fs.existsSync(PRIVATE_KEY)) {
    console.error(`Klucz już istnieje: ${PRIVATE_KEY} (usuń go ręcznie, żeby wygenerować nowy).`);
    process.exitCode = 1;
    return;
  }
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  fs.mkdirSync(path.dirname(PRIVATE_KEY), { recursive: true });
  fs.writeFileSync(PRIVATE_KEY, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  fs.writeFileSync(PUBLIC_KEY, publicKey.export({ type: 'spki', format: 'pem' }));
  console.log(`Klucz prywatny: ${PRIVATE_KEY} (poza repo - zrób kopię!)`);
  console.log(`Klucz publiczny: ${path.relative(ROOT, PUBLIC_KEY)}`);
}

function sign() {
  if (!fs.existsSync(PRIVATE_KEY)) {
    console.error(`Brak klucza prywatnego (${PRIVATE_KEY}) - najpierw: node tools/sign-integrity.js --keygen`);
    process.exitCode = 1;
    return;
  }
  const signature = signManifest(fs.readFileSync(MANIFEST), fs.readFileSync(PRIVATE_KEY));
  fs.writeFileSync(SIGNATURE, signature + '\n');
  console.log(`Podpisano ${path.basename(MANIFEST)} -> ${path.basename(SIGNATURE)}`);
}

function verifySignature() {
  if (!fs.existsSync(SIGNATURE) || !fs.existsSync(PUBLIC_KEY)) {
    console.error('Brak integrity.sig lub integrity.pub - manifest nie jest podpisany.');
    process.exitCode = 1;
    return;
  }
  const ok = verifyManifest(
    fs.readFileSync(MANIFEST),
    fs.readFileSync(SIGNATURE, 'utf8').trim(),
    fs.readFileSync(PUBLIC_KEY),
  );
  console.log(ok ? 'Podpis manifestu: OK' : 'Podpis manifestu: NIEPOPRAWNY (manifest mógł zostać podmieniony)');
  if (!ok) process.exitCode = 1;
}

if (require.main === module) {
  if (process.argv.includes('--keygen')) keygen();
  else if (process.argv.includes('--verify')) verifySignature();
  else sign();
}

module.exports = { signManifest, verifyManifest };
