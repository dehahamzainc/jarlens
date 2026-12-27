package demo;

/** The name of the calling method is the key, as some code hiding tools do. The text is https://example.invalid/caller. */
public class EncodedByCaller {
    static String address() { return CallerDecoder.read("\u008c\u0091\u0099\u009f\u00dd\u00ff\u00c1\u00cc\u008a\u009c\u0084\u0089\u00b2\u0095\u00a6\u00cf\u0085\u0082\u0093\u0093\u008d\u008d\u0080\u00dd\u0086\u0092\u009f\u0088\u0080\u009f"); }
}
