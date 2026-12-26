const crypto = require('crypto');

function f() {
  crypto.getDiffieHellman('modp2');  // want: DH-group1
  crypto.getDiffieHellman('modp14');  // want: DH-group14
}
