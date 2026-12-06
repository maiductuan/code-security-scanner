const crypto = require('crypto');
const https = require('https');

// 1. Explicit CORS origin header
exports.configureCorsSafe = (req, res) => {
  res.header('Access-Control-Allow-Origin', 'https://app.example.com');
  res.json({ ok: true });
};


// 2. Required environment variable without hardcoded fallback
exports.getDbPasswordSafe = () => {
  const dbPass = process.env.DB_PASSWORD;
  if (!dbPass) throw new Error('DB_PASSWORD is required');
  return dbPass;
};


// 3. Safe JSON parsing instead of node-serialize
exports.parsePayloadSafe = (req, res) => {
  const obj = JSON.parse(String(req.body.payload || '{}'));
  res.json(obj);
};


// 4. Strong authenticated encryption AES-256-GCM
exports.encryptTokenSafe = (encKey, nonceBuf, data) => {
  const cipher = crypto.createCipheriv('aes-256-gcm', encKey, nonceBuf);
  return Buffer.concat([cipher.update(data), cipher.final()]);
};


// 5. Strict TLS verification enabled
exports.createHttpAgentSafe = () => {
  return new https.Agent({ rejectUnauthorized: true });
};
