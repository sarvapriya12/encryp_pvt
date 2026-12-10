class Names {
  void f() throws Exception {
    javax.crypto.Cipher.getInstance("Ascon-AEAD128");  // want: Ascon-AEAD128
  }
}
