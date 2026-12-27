package demo;

/** Has the parts of a remote shell, but the methods are not connected and never called. */
public class RemoteShell {
    static java.net.Socket connect() throws Exception { return new java.net.Socket("example.invalid", 1); }
    static Process start() throws Exception { return new ProcessBuilder("example-does-not-exist").start(); }
    static java.io.InputStream read(Process process) { return process.getInputStream(); }
}
