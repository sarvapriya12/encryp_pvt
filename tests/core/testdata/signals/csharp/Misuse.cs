// Fixture for the signals tests. Intentionally insecure. Never compiled or run.
using System.Security.Cryptography;

class Misuse {
    void Run(string pw, byte[] salt) {
        new Rfc2898DeriveBytes("hunter2", salt, 100000);
        new Rfc2898DeriveBytes(pw, new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 }, 100000);
    }
}
