const crypto = require('crypto');
const https = require('https');
const serialize = require('node-serialize');

// 1. Permissive CORS header wildcard (SEC-COR-001)
exports.configureCorsUnsafe = (req, res) => {
  res.header('Access-Control-Allow-Origin', '*');
  res.json({ ok: true });
};


// 2. Hardcoded env fallback database password (SEC-SEC-001)
exports.getDbPasswordUnsafe = () => {
  const dbPass = process.env.DB_PASSWORD || 'prod-fallback-db-pass-99';
  return dbPass;
};


// 3. Insecure deserialization via node-serialize (SEC-INJ-006)
exports.parsePayloadUnsafe = (req, res) => {
  const obj = serialize.unserialize(req.body.payload);
  res.json(obj);
};


// 4. Dynamic code evaluation via new Function() (SEC-INJ-003)
exports.compileExpressionUnsafe = (req, res) => {
  const fn = new Function(req.body.expr);
  res.json({ result: fn() });
};


// 5. Weak block cipher DES-ECB (SEC-CRYPTO-002)
exports.encryptTokenUnsafe = (encKey, ivBuf, data) => {
  const cipher = crypto.createCipheriv('des-ecb', encKey, ivBuf);
  return Buffer.concat([cipher.update(data), cipher.final()]);
};


// 6. Disabled TLS certificate verification (SEC-CRYPTO-005)
exports.createHttpAgentUnsafe = () => {
  return new https.Agent({ rejectUnauthorized: false });
};
