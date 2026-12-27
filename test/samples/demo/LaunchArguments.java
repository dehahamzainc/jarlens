package demo;

/** Never called. */
public class LaunchArguments {
    static boolean has() { return System.getProperty("sun.java.command").contains("--accessToken"); }
}
