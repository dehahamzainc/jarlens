package demo;

/** Decodes the text of EncodedCalls. Nothing here opens an address. */
public class TextDecoder {
    static String read(String text, int key) {
        char[] letters = text.toCharArray();
        for (int i = 0; i < letters.length; i++) letters[i] = (char) (letters[i] ^ ((key + i * 7) & 0xff));
        return new String(letters);
    }
}
