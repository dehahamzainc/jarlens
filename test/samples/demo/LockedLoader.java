package demo;

import javax.crypto.Cipher;

/** Decrypts and loads code, but is never called and no code comes with it. */
public class LockedLoader extends ClassLoader {
    Class<?> open(Cipher cipher, byte[] code) throws Exception {
        byte[] plain = cipher.doFinal(code);
        return defineClass(null, plain, 0, plain.length);
    }
}
