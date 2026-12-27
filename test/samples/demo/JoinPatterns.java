package demo;

/** Ordinary joined text next to network access. */
public class JoinPatterns {
    static void open(String address) throws Exception { new java.net.URL(address).openConnection(); }
    static String[] texts(String a, String b, String c) {
        return new String[] {a + b + c + ": ", a + " (" + b + c + ")", a + b + " / " + c, a + b + c + "...", a + b + "-" + c};
    }
}
