package demo;

import java.security.cert.X509Certificate;
import javax.net.ssl.X509TrustManager;

/** Accepts every certificate. No connection ever uses it. */
public class TrustEveryone implements X509TrustManager {
    public void checkClientTrusted(X509Certificate[] chain, String type) { }
    public void checkServerTrusted(X509Certificate[] chain, String type) { }
    public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
}
