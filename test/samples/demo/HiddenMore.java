package demo;

/** Every hidden text is http://example.invalid, a reserved test address. */
public class HiddenMore {
    // Each letter minus 7.
    static byte[] shifted() {
        return new byte[] {97, 109, 109, 105, 51, 40, 40, 94, 113, 90, 102, 105, 101, 94, 39, 98, 103, 111, 90, 101, 98, 93};
    }
    // XOR with 33, 34, 35 and so on.
    static byte[] rolling() {
        return new byte[] {73, 86, 87, 84, 31, 9, 8, 77, 81, 75, 70, 92, 65, 75, 1, 89, 95, 68, 82, 88, 92, 82};
    }
    // XOR with 150, stored as text.
    static String text() { return "\u00fe\u00e2\u00e2\u00e6\u00ac\u00b9\u00b9\u00f3\u00ee\u00f7\u00fb\u00e6\u00fa\u00f3\u00b8\u00ff\u00f8\u00e0\u00f7\u00fa\u00ff\u00f2"; }
    static String letters() {
        return new StringBuilder().append('h').append('t').append('t').append('p').append(':').append('/').append('/').append('e').append('x').append('a').append('m').append('p').append('l').append('e').append('.').append('i').append('n').append('v').append('a').append('l').append('i').append('d').toString();
    }
}
