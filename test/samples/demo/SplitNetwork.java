package demo;

/** Network access here, code loading in OwnLoader. */
public class SplitNetwork {
    static Class<?> fetch() throws Exception {
        byte[] code = new java.net.URL("https://example.invalid/").openStream().readAllBytes();
        return new OwnLoader().define(null, code);
    }
}
