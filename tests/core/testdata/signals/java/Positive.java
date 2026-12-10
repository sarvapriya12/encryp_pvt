// Fixture for the signals tests. Intentionally insecure. Never compiled or run.
package fx;

import com.auth0.jwt.algorithms.Algorithm;
import io.jsonwebtoken.SignatureAlgorithm;
import javax.net.ssl.*;
import java.security.cert.X509Certificate;
import java.util.Random;
import org.apache.commons.net.ftp.FTPClient;
import org.apache.commons.net.telnet.TelnetClient;
import org.apache.http.conn.ssl.NoopHostnameVerifier;

public class Positive {
    static final String ENDPOINT = "http://api.corp.net/v1";

    void urls() throws Exception {
        java.net.URL u = new java.net.URL("ftp://files.corp.net/a");
        String d = "ldap://dir.corp.net:389";
        FTPClient ftp = new FTPClient();
        TelnetClient tn = new TelnetClient();
    }

    SSLContext oldTls() throws Exception {
        return SSLContext.getInstance("TLSv1");
    }

    void protocols(SSLSocket s) {
        s.setEnabledProtocols(new String[] {"SSLv3", "TLSv1.2"});
    }

    HostnameVerifier allowAll() {
        return (hostname, session) -> true;
    }

    void noop() {
        HttpsURLConnection.setDefaultHostnameVerifier(NoopHostnameVerifier.INSTANCE);
        Object o = new NoopHostnameVerifier();
    }

    void inline() {
        Object t = new X509TrustManager() {
            public void checkClientTrusted(X509Certificate[] c, String a) {}
            public void checkServerTrusted(X509Certificate[] c, String a) {}
            public X509Certificate[] getAcceptedIssuers() { return null; }
        };
        Object h = new HostnameVerifier() {
            public boolean verify(String host, SSLSession session) { return true; }
        };
    }

    void unsigned() {
        Algorithm a = Algorithm.none();
        Object b = io.jsonwebtoken.Jwts.builder().signWith(SignatureAlgorithm.NONE, "");
    }

    long sessionToken() {
        return new Random().nextLong();
    }
}
