package demo;

/** Ordinary code often joins an address from a few parts. */
public class JoinedWords {
    static String address() { return new StringBuilder().append("https://").append("example.invalid").append("/help").toString(); }
}
