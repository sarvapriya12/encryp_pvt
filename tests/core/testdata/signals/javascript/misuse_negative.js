// Fixture for the signals tests. Intentionally insecure. Never compiled or run.
const crypto = require("crypto");
const jwt = require("jsonwebtoken");

function misuseNegative(key, pw, data) {
  const iv = crypto.randomBytes(16);
  const salt = crypto.randomBytes(16);
  crypto.createCipheriv("aes-128-cbc", key, iv);
  crypto.createHmac("sha256", key);
  jwt.sign(data, process.env.SECRET);
  crypto.pbkdf2Sync(pw, salt, 100000, 32, "sha256");
}
