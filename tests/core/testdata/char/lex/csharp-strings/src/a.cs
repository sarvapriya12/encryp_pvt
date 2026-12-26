using System.Security.Cryptography;
class C {
    void F(string x) {
        var v = @"hello";
        var s = $"{x} {MD5.Create()}";
    }
}
