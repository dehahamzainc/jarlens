package demo;

/** Looks up a class by name, but never calls it. */
public class ReflectedRun {
    static String name() throws Exception { return Class.forName("java.lang.Runtime").getMethod("getRuntime").getName(); }
}
