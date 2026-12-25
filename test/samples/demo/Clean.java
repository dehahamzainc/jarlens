package demo;

public class Clean {
    static final byte[] ICON = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
    static String site() { return "https://example.com/wiki"; }
    static int pick(int n) {
        switch (n) { case 0: return 5; case 1: return 9; case 2: return 12; default: return 0; }
    }
}
