package demo;

/** A class loader of its own that is never used. */
public class OwnLoader extends ClassLoader {
    Class<?> define(String name, byte[] code) { return defineClass(name, code, 0, code.length); }
}
