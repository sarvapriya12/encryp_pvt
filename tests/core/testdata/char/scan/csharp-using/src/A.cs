using System.Security.Cryptography;

class A {
    void F(byte[] pw, byte[] salt) {
        Rfc2898DeriveBytes.Pbkdf2(pw, salt, 100000, HashAlgorithmName.SHA1, 32);
    }
}
