package demo;

/** Every hidden text points to a reserved test domain. */
public class Hidden {
    // http://example.invalid
    static String bytes(int n) {
        switch (n) { case 1: return "a"; case 2: return "b"; default: break; }
        return new String(new byte[] {104, 116, 116, 112, 58, 47, 47, 101, 120, 97, 109, 112, 108, 101, 46, 105, 110, 118, 97, 108, 105, 100});
    }
    // The same address, each letter XOR 90.
    static byte[] xor() {
        return new byte[] {50, 46, 46, 42, 96, 117, 117, 63, 34, 59, 55, 42, 54, 63, 116, 51, 52, 44, 59, 54, 51, 62};
    }
    static String base64() { return "aHR0cDovL2V4YW1wbGUuaW52YWxpZA=="; }
}
