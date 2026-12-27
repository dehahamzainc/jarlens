package demo;

public class CallerDecoder {
    static String read(String text) {
        StackTraceElement caller = new Throwable().getStackTrace()[1];
        String key = caller.getClassName() + caller.getMethodName();
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < text.length(); i++) out.append((char) (text.charAt(i) ^ key.charAt(i % key.length()) ^ 0x80));
        return out.toString();
    }
}
