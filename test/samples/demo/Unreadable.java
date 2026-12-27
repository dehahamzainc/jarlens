package demo;

/** Texts that no rule can read, next to network access. They are random letters. */
public class Unreadable {
    static void open(String address) throws Exception { new java.net.URL(address).openConnection(); }
    static String[] texts() { return new String[] {"\u00a5\u00e5\u013b\u01a7\u0229\u02c1\u036f\u0433\u050d\u05fd\u0703\u081f", "\u00ca\u010a\u0160\u01cc\u024e\u02e6\u0394\u0458\u0532\u0622\u0728\u0844", "\u00ef\u012f\u0185\u01f1\u0273\u030b\u03b9\u047d\u0557\u0647\u074d\u0869", "\u0114\u0154\u01aa\u0216\u0298\u0330\u03de\u04a2\u057c\u066c\u0772\u088e", "\u0139\u0179\u01cf\u023b\u02bd\u0355\u0403\u04c7\u05a1\u0691\u0797\u08b3", "\u015e\u019e\u01f4\u0260\u02e2\u037a\u0428\u04ec\u05c6\u06b6\u07bc\u08d8"}; }
}
