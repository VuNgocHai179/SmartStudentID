import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.foreign.ValueLayout;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** Finds the Debug Shell text box of a running JCIDE and reads it. It only reads, it never sends input. */
final class DebugShellWindow {

    private static final ValueLayout.OfLong LONG = ValueLayout.JAVA_LONG;
    private static final ValueLayout.OfInt INT = ValueLayout.JAVA_INT;
    private static final java.lang.foreign.AddressLayout PTR = ValueLayout.ADDRESS;
    private static final int WM_GETTEXT = 0x000D;
    private static final int WM_GETTEXTLENGTH = 0x000E;
    private static final int SMTO_ABORTIFHUNG = 0x0002;
    private static final int TIMEOUT_MS = 1000;

    private static final SymbolLookup USER32 = SymbolLookup.libraryLookup("user32", Arena.global());
    private static final MethodHandle FIND_WINDOW_EX =
            user32("FindWindowExW", FunctionDescriptor.of(LONG, LONG, LONG, PTR, PTR));
    private static final MethodHandle GET_PROCESS_ID =
            user32("GetWindowThreadProcessId", FunctionDescriptor.of(INT, LONG, PTR));
    private static final MethodHandle GET_CLASS_NAME =
            user32("GetClassNameW", FunctionDescriptor.of(INT, LONG, PTR, INT));
    private static final MethodHandle IS_VISIBLE = user32("IsWindowVisible", FunctionDescriptor.of(INT, LONG));
    private static final MethodHandle SEND_MESSAGE = user32("SendMessageTimeoutW",
            FunctionDescriptor.of(LONG, LONG, INT, LONG, PTR, INT, INT, PTR));

    private long shell;
    private int lastLength = -1;
    private String lastText = "";

    /** Text of the Debug Shell, or null when JCIDE is not running or has no Debug Shell with APDUs. */
    String read() {
        int length = shell != 0 && isVisible(shell) ? textLength(shell) : -1;
        if (length <= 0) {
            shell = findShell();
            lastLength = -1;
            if (shell == 0) return null;
            length = textLength(shell);
        }
        if (length != lastLength) {
            lastText = text(shell, length);
            lastLength = length;
        }
        return lastText;
    }

    private static long findShell() {
        long best = 0;
        int bestScore = 0;
        for (long window : jcideTextBoxes()) {
            int exchanges = DebugShellLog.parse(text(window, textLength(window))).size();
            int score = exchanges == 0 ? 0 : exchanges + (isVisible(window) ? 1_000_000 : 0);
            if (score > bestScore) {
                best = window;
                bestScore = score;
            }
        }
        return best;
    }

    private static List<Long> jcideTextBoxes() {
        List<Long> found = new ArrayList<>();
        java.util.Set<Long> jcide = new java.util.HashSet<>();
        ProcessHandle.allProcesses()
                .filter(p -> p.info().command().orElse("").toLowerCase().endsWith("\\jcide.exe"))
                .forEach(p -> jcide.add(p.pid()));
        if (jcide.isEmpty()) return found;
        for (long top : children(0)) {
            if (jcide.contains(processId(top))) collectTextBoxes(top, found);
        }
        return found;
    }

    private static void collectTextBoxes(long parent, List<Long> found) {
        for (long child : children(parent)) {
            if (className(child).startsWith("RICHEDIT")) found.add(child);
            collectTextBoxes(child, found);
        }
    }

    private static List<Long> children(long parent) {
        List<Long> result = new ArrayList<>();
        long child = 0;
        // The window order can change while it is read: stop instead of going round.
        while (result.size() < 5000) {
            long after = child;
            child = (long) call(() -> (long) FIND_WINDOW_EX.invokeExact(parent, after,
                    MemorySegment.NULL, MemorySegment.NULL));
            if (child == 0) break;
            result.add(child);
        }
        return result;
    }

    private static long processId(long window) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment pid = arena.allocate(INT);
            call(() -> (int) GET_PROCESS_ID.invokeExact(window, pid));
            return Integer.toUnsignedLong(pid.get(INT, 0));
        }
    }

    private static String className(long window) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment name = arena.allocate(512);
            int chars = (int) call(() -> (int) GET_CLASS_NAME.invokeExact(window, name, 256));
            return utf16(name, chars);
        }
    }

    private static boolean isVisible(long window) {
        return (int) call(() -> (int) IS_VISIBLE.invokeExact(window)) != 0;
    }

    private static int textLength(long window) {
        return (int) send(window, WM_GETTEXTLENGTH, 0, MemorySegment.NULL);
    }

    private static String text(long window, int length) {
        if (length <= 0) return "";
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment buffer = arena.allocate((length + 1L) * 2);
            return utf16(buffer, (int) send(window, WM_GETTEXT, length + 1L, buffer));
        }
    }

    /** 0 when the window is gone or JCIDE does not answer in time. */
    private static long send(long window, int message, long wParam, MemorySegment lParam) {
        try (Arena arena = Arena.ofConfined()) {
            MemorySegment result = arena.allocate(LONG);
            long ok = (long) call(() -> (long) SEND_MESSAGE.invokeExact(window, message, wParam, lParam,
                    SMTO_ABORTIFHUNG, TIMEOUT_MS, result));
            return ok == 0 ? 0 : result.get(LONG, 0);
        }
    }

    private static String utf16(MemorySegment buffer, int chars) {
        return new String(buffer.asSlice(0, Math.max(0, chars) * 2L).toArray(ValueLayout.JAVA_BYTE),
                StandardCharsets.UTF_16LE);
    }

    private static MethodHandle user32(String name, FunctionDescriptor type) {
        return Linker.nativeLinker().downcallHandle(USER32.find(name).orElseThrow(), type);
    }

    private interface NativeCall {
        Object run() throws Throwable;
    }

    private static Object call(NativeCall nativeCall) {
        try {
            return nativeCall.run();
        } catch (Throwable t) {
            throw new IllegalStateException("user32 call failed", t);
        }
    }
}
