package demo;

import javax.net.ssl.SSLSocketFactory;

public class TlsSocket {
    static String token(net.minecraft.client.User user) { return user.getAccessToken(); }
    static java.net.Socket open(SSLSocketFactory factory) throws Exception { return factory.createSocket("example.invalid", 443); }
}
