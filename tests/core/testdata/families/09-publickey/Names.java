class Names {
  void f() throws Exception {
    java.security.KeyPairGenerator.getInstance("EC");  // want: ECC
  }
}
