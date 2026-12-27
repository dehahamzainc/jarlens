package demo;

/** Never called, and the program does not exist. */
public class StartsJava {
    static Process start() throws Exception {
        return new ProcessBuilder(System.getProperty("java.home") + "/bin/java", "-cp", "example", "example.DoesNotExist").start();
    }
}
