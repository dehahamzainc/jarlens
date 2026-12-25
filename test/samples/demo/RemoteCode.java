package demo;

public class RemoteCode {
    static void open() throws Exception { new java.net.URL("https://example.invalid/").openConnection(); }
    static ClassLoader loader() { return new java.net.URLClassLoader(new java.net.URL[0]); }
    static void run() throws Exception { new ProcessBuilder("example-does-not-exist").start(); }
}
