import java.security.MessageDigest;
class A {
    String alg;
    void init() { this.alg = "MD5"; }
    void run() throws Exception { MessageDigest.getInstance(alg); }
}
