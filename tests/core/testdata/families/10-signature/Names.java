class Names {
  void f() throws Exception {
    java.security.Signature.getInstance("Ed448");  // want: Ed448
    java.security.Signature.getInstance("EdDSA");  // want: EdDSA
  }
}
