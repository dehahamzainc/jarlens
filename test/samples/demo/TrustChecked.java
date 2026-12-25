package demo;

import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import javax.net.ssl.X509TrustManager;

/** Refuses certificates, so it must not be reported. */
public class TrustChecked implements X509TrustManager {
    public void checkClientTrusted(X509Certificate[] chain, String type) throws CertificateException { throw new CertificateException(); }
    public void checkServerTrusted(X509Certificate[] chain, String type) throws CertificateException { throw new CertificateException(); }
    public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
}
