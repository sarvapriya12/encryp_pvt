const crypto = require("crypto");
function wrap(n) { crypto.createHash(n); }
wrap("md5");
