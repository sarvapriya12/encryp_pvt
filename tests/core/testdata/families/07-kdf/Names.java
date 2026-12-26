class Names {
  void f() throws Exception {
    javax.crypto.SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1");  // want: PBKDF2-HMAC-SHA-1
    javax.crypto.SecretKeyFactory.getInstance("PBKDF2WithHmacSHA224");  // want: PBKDF2-HMAC-SHA-224
    javax.crypto.SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");  // want: PBKDF2-HMAC-SHA-256
    javax.crypto.SecretKeyFactory.getInstance("PBKDF2WithHmacSHA384");  // want: PBKDF2-HMAC-SHA-384
    javax.crypto.SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512");  // want: PBKDF2-HMAC-SHA-512
  }
}
