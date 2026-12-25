package demo;

/** Both hidden texts are http://example.invalid, a reserved test address. */
public class HiddenKeys {
    // Letters stored as int.
    static int[] numbers() { return new int[] {104, 116, 116, 112, 58, 47, 47, 101, 120, 97, 109, 112, 108, 101, 46, 105, 110, 118, 97, 108, 105, 100}; }
    // XOR with the word below, one letter after the other.
    static String word() { return "kedi"; }
    static byte[] keyed() { return new byte[] {3, 17, 16, 25, 81, 74, 75, 12, 19, 4, 9, 25, 7, 0, 74, 0, 5, 19, 5, 5, 2, 1}; }
}
