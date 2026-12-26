class Names {
  void f() throws Exception {
    javax.crypto.Mac.getInstance("HmacMD5");  // want: HMAC-MD5
    javax.crypto.Mac.getInstance("HmacSHA1");  // want: HMAC-SHA-1
    javax.crypto.Mac.getInstance("HmacSHA224");  // want: HMAC-SHA-224
    javax.crypto.Mac.getInstance("HmacSHA256");  // want: HMAC-SHA-256
    javax.crypto.Mac.getInstance("HmacSHA384");  // want: HMAC-SHA-384
    javax.crypto.Mac.getInstance("HmacSHA512");  // want: HMAC-SHA-512
    javax.crypto.Mac.getInstance("HmacSHA512/256");  // want: HMAC-SHA-512/256
    javax.crypto.Mac.getInstance("HmacSHA3-256");  // want: HMAC-SHA3-256
    javax.crypto.Mac.getInstance("AESCMAC");  // want: CMAC
    javax.crypto.Mac.getInstance("AESGMAC");  // want: GMAC
    javax.crypto.Mac.getInstance("KMAC128");  // want: KMAC128
    javax.crypto.Mac.getInstance("KMAC256");  // want: KMAC256
    javax.crypto.Mac.getInstance("Poly1305");  // want: Poly1305
  }
}
