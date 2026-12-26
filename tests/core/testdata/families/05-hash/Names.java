class Names {
  void f() throws Exception {
    java.security.MessageDigest.getInstance("GOST3411-2012-256");  // want: Streebog
    java.security.MessageDigest.getInstance("Ascon-Hash256");  // want: Ascon-Hash256
  }
}
