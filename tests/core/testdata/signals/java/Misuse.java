// Fixture for the signals tests. Intentionally insecure. Never compiled or run.
package fx;

import javax.crypto.spec.*;
import javax.net.ssl.*;
import java.security.*;
import java.security.cert.X509Certificate;

public class Misuse {
    void keys() throws Exception {
        new SecretKeySpec("0123456789abcdef".getBytes(), "AES");
        new DESKeySpec("01234567".getBytes());
    }

    void secrets(KeyStore ks, KeyManagerFactory kmf, java.io.InputStream in) throws Exception {
        new PBEKeySpec("hunter2".toCharArray());
        ks.load(in, "changeit".toCharArray());
        kmf.init(ks, "changeit".toCharArray());
        ks.getKey("alias", "changeit".toCharArray());
    }

    void parameters(char[] pw) throws Exception {
        new IvParameterSpec(new byte[] {1, 2, 3});
        new GCMParameterSpec(128, new byte[12]);
        new PBEParameterSpec(new byte[] {1, 2, 3}, 10000);
        new PBEKeySpec(pw, "fixedsalt".getBytes(), 10000, 256);
        SecureRandom r = new SecureRandom();
        r.setSeed(12345L);
        new SecureRandom("seed".getBytes());
    }
}

class Trusting implements X509TrustManager {
    public void checkClientTrusted(X509Certificate[] c, String a) {}
    public void checkServerTrusted(X509Certificate[] c, String a) {}
    public X509Certificate[] getAcceptedIssuers() { return null; }
}

class AnyName implements HostnameVerifier {
    public boolean verify(String host, SSLSession session) { return true; }
}
