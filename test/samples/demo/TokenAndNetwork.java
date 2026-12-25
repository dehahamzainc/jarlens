package demo;

/** The two methods are unrelated: nothing is ever sent. */
public class TokenAndNetwork {
    static int length(net.minecraft.client.User user) { return user.getAccessToken().length(); }
    static void open() throws Exception { new java.net.URL("https://example.invalid/").openConnection(); }
}
