package demo;

/** The texts are https://example.invalid/panel and "Hello there, player!". */
public class EncodedCalls {
    static String address() { return TextDecoder.read("\u0033\u0016\u001d\u0000\u0004\u0044\u00aa\u00a3\u00f6\u00e2\u00c0\u00c5\u00df\u00da\u00d8\u00ea\u00a2\u00bc\u00af\u0081\u008b\u0087\u0091\u00d3\u0073\u006b\u007f\u007d\u0073", 91); }
    static String hello() { return TextDecoder.read("\u0069\u004d\u0043\u005a\u0052\u0064\u003f\u003a\u003c\u0012\u0002\u0042\u0055\u000c\u00ef\u00eb\u00e8\u00fd\u00ed\u0087", 33); }
}
