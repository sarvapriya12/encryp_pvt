class Names {
  void f() throws Exception {
    new java.util.Random();  // want: LCG
    new java.security.SecureRandom();  // want: Java-SecureRandom
    java.security.SecureRandom.getInstance("DRBG");  // want: DRBG
  }
}
