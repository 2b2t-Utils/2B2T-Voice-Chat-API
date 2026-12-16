package vcrelay.testkit;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;

public final class TestRunner {
    public static void main(String[] args) throws Exception {
        int passed = 0;
        List<String> failures = new ArrayList<>();
        long started = System.nanoTime();
        for (String className : args) {
            Class<?> type = Class.forName(className);
            Method[] methods = type.getDeclaredMethods();
            Arrays.sort(methods, Comparator.comparing(Method::getName));
            for (Method method : methods) {
                if (!method.getName().startsWith("test") || !Modifier.isStatic(method.getModifiers())
                        || method.getParameterCount() != 0) {
                    continue;
                }
                String label = type.getSimpleName() + "." + method.getName();
                long t0 = System.nanoTime();
                try {
                    method.setAccessible(true);
                    method.invoke(null);
                    passed++;
                    System.out.printf("  PASS %-60s %5d ms%n", label, (System.nanoTime() - t0) / 1_000_000);
                } catch (InvocationTargetException e) {
                    Throwable cause = e.getCause();
                    failures.add(label + ": " + cause);
                    System.out.printf("  FAIL %-60s %s%n", label, cause);
                    cause.printStackTrace(System.out);
                }
            }
        }
        System.out.printf("%n%d passed, %d failed in %.1f s%n", passed, failures.size(), (System.nanoTime() - started) / 1e9);
        for (String failure : failures) {
            System.out.println("  - " + failure);
        }
        System.exit(failures.isEmpty() ? 0 : 1);
    }
}
