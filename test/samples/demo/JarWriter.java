package demo;

/** Never called. */
public class JarWriter {
    static boolean wanted(String name) { return name.endsWith(".jar"); }
    static Object list(java.nio.file.Path folder) throws Exception { return java.nio.file.Files.walk(folder); }
    static Object read(java.io.File file) throws Exception { return new java.util.jar.JarFile(file); }
    static Object write(java.io.OutputStream out) throws Exception { return new java.util.jar.JarOutputStream(out); }
}
