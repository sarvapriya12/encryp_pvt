// Fixture for the signals tests. Intentionally insecure. Never compiled or run.
package fx;

import javax.crypto.spec.*;
import javax.net.ssl.*;
import java.security.*;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;

public class MisuseNegative {
    void run(byte[] key, char[] pw, byte[] salt, KeyStore ks, SecureRandom r) throws Exception {
        new SecretKeySpec(key, "AES");
        new PBEKeySpec(pw, salt, 10000, 256);
        ks.load(null, null);
        byte[] iv = new byte[16];
        r.nextBytes(iv);
        new IvParameterSpec(iv);
        new SecureRandom();
        r.setSeed(r.generateSeed(16));
    }
}

class Checking implements X509TrustManager {
    private X509TrustManager inner;
    public void checkClientTrusted(X509Certificate[] c, String a) {}
    public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException { inner.checkServerTrusted(c, a); }
    public X509Certificate[] getAcceptedIssuers() { return null; }
}

class SameName implements HostnameVerifier {
    public boolean verify(String host, SSLSession session) { return host.equals(session.getPeerHost()); }
}
