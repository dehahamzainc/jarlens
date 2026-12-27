package demo;

/** Decodes https://example.invalid/table when the class starts. */
public class EncodedTable {
    private static final String[] TEXTS = new String[1];
    static {
        String text = "\u0194\u019d\u019a\u0193\u0193\u0157\u0149\u0146\u0179\u0189\u016f\u0178\u0178\u0171\u0167\u012d\u0165\u0167\u016c\u0154\u015c\u0156\u014e\u0116\u0158\u0142\u0140\u0147\u013d";
        StringBuilder out = new StringBuilder();
        int i = 0;
        while (i < text.length()) { out.append((char) (text.charAt(i) - 300 + i * 3)); i++; }
        TEXTS[0] = out.toString().intern();
    }
    static String first() { return TEXTS[0]; }
}
