import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;

class A {
    void f() throws Exception {
        new ECGenParameterSpec("secp256r1");
        KeyPairGenerator.getInstance("EC");
    }
}
