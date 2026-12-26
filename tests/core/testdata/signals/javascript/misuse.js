// Fixture for the signals tests. Intentionally insecure. Never compiled or run.
const crypto = require("crypto");
const jwt = require("jsonwebtoken");

function misuse(pw, salt, data) {
  const key = Buffer.from("0123456789abcdef");
  crypto.createCipheriv("aes-128-cbc", key, Buffer.alloc(16, 0));
  crypto.createHmac("sha256", "secret");
  crypto.createSecretKey(Buffer.from("secret"));
  jwt.sign(data, "secret");
  crypto.pbkdf2Sync("hunter2", salt, 100000, 32, "sha256");
  crypto.scryptSync(pw, "salt", 32);
}
