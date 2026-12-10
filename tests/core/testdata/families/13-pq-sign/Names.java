class Names {
  void f() throws Exception {
    java.security.Signature.getInstance("ML-DSA-44");  // want: ML-DSA-44
    java.security.Signature.getInstance("ML-DSA-65");  // want: ML-DSA-65
    java.security.Signature.getInstance("ML-DSA-87");  // want: ML-DSA-87
    java.security.Signature.getInstance("SLH-DSA-SHA2-128s");  // want: SLH-DSA-SHA2-128s
    java.security.Signature.getInstance("SLH-DSA-SHA2-128f");  // want: SLH-DSA-SHA2-128f
    java.security.Signature.getInstance("SLH-DSA-SHA2-192s");  // want: SLH-DSA-SHA2-192s
    java.security.Signature.getInstance("SLH-DSA-SHA2-192f");  // want: SLH-DSA-SHA2-192f
    java.security.Signature.getInstance("SLH-DSA-SHA2-256s");  // want: SLH-DSA-SHA2-256s
    java.security.Signature.getInstance("SLH-DSA-SHA2-256f");  // want: SLH-DSA-SHA2-256f
    java.security.Signature.getInstance("SLH-DSA-SHAKE-128s");  // want: SLH-DSA-SHAKE-128s
    java.security.Signature.getInstance("SLH-DSA-SHAKE-128f");  // want: SLH-DSA-SHAKE-128f
    java.security.Signature.getInstance("SLH-DSA-SHAKE-192s");  // want: SLH-DSA-SHAKE-192s
    java.security.Signature.getInstance("SLH-DSA-SHAKE-192f");  // want: SLH-DSA-SHAKE-192f
    java.security.Signature.getInstance("SLH-DSA-SHAKE-256s");  // want: SLH-DSA-SHAKE-256s
    java.security.Signature.getInstance("SLH-DSA-SHAKE-256f");  // want: SLH-DSA-SHAKE-256f
    java.security.KeyPairGenerator.getInstance("LMS", "BCPQC");  // want: LMS
    java.security.KeyPairGenerator.getInstance("XMSS", "BCPQC");  // want: XMSS
  }
}
