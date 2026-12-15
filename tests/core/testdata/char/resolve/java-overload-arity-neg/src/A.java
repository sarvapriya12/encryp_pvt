import java.security.MessageDigest;
class A {
    static void h(String y) throws Exception { MessageDigest.getInstance(y); }
    static void h(String y, int n) {}
    static void run() throws Exception { h("MD5", 1); }
}
