class Names {
  void f() throws Exception {
    javax.crypto.Cipher.getInstance("ARIA/CBC/PKCS5Padding");  // want: ARIA
    javax.crypto.KeyGenerator.getInstance("AES");  // want: AES
  }
}
