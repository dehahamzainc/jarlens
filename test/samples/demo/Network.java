package demo;

public class Network {
    static void open() throws Exception { new java.net.URL("https://example.invalid/").openConnection(); }
}
