import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

class A {
    void f(char[] pw, byte[] salt) throws Exception {
        new PBEKeySpec(pw, salt, 1000);
        SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1");
    }
}
