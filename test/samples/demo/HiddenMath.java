package demo;

/** The hidden texts are http:// and https://example.invalid, a reserved test address. */
public class HiddenMath {
    // Each letter is the result of a XOR.
    static char[] letters() {
        int key = 90;
        return new char[] {(char) (50 ^ key), (char) (46 ^ key), (char) (46 ^ key), (char) (42 ^ key), (char) (96 ^ key), (char) (117 ^ key), (char) (117 ^ key), (char) (63 ^ key), (char) (34 ^ key), (char) (59 ^ key), (char) (55 ^ key), (char) (42 ^ key), (char) (54 ^ key), (char) (63 ^ key), (char) (116 ^ key), (char) (51 ^ key), (char) (52 ^ key), (char) (44 ^ key), (char) (59 ^ key), (char) (54 ^ key), (char) (51 ^ key), (char) (62 ^ key)};
    }
    // Each letter is the result of a subtraction, and the text is split over two builders.
    static String split() {
        int key = 1000;
        String first = new StringBuilder().append((char) (1104 - key)).append((char) (1116 - key)).append((char) (1116 - key)).toString();
        String second = new StringBuilder().append((char) (1112 - key)).append((char) (1115 - key)).append((char) (1058 - key)).append((char) (1047 - key)).append((char) (1047 - key)).append((char) (1101 - key)).append((char) (1120 - key)).append((char) (1097 - key)).append((char) (1109 - key)).append((char) (1112 - key)).append((char) (1108 - key)).append((char) (1101 - key)).append((char) (1046 - key)).append((char) (1105 - key)).append((char) (1110 - key)).append((char) (1118 - key)).append((char) (1097 - key)).append((char) (1108 - key)).append((char) (1105 - key)).append((char) (1100 - key)).toString();
        return first.concat(second);
    }
}
