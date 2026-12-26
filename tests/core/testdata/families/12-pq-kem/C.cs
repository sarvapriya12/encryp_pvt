using System.Security.Cryptography;

class C {
  void F() {
    MLKem.GenerateKey(MLKemAlgorithm.MLKem768);  // want: ML-KEM-768
  }
}
