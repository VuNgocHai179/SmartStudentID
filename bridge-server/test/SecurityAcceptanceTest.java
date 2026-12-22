import java.lang.reflect.InvocationTargetException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;

/**
 * Security acceptance suite: every security mechanism of the bridge and the card it relays to, each with an
 * allowed case and an attack case, the expected and the observed outcome, and the data state after the step.
 * Run with bridge-server/run-security-tests.bat; it prints the table and writes it as Markdown when given a path.
 */
public class SecurityAcceptanceTest {

    static final String VALID = "Hợp lệ";
    static final String ATTACK = "Vi phạm";

    /** One step of a case: what was observed and the data state checked after it. */
    static final class Seen {
        final String actual;
        final String data;

        Seen(String actual, String data) {
            this.actual = actual;
            this.data = data;
        }
    }

    interface Case {
        Seen run() throws Exception;
    }

    /** A case as a group declares it; it runs later, so a test runner can list and run each case on its own. */
    static final class Def {
        String group, id, mechanism, where, kind, scenario, expected;
        Case body;
    }

    /** The outcome of one case, with the requests and card commands it sent as evidence. */
    static final class Row {
        String group, id, mechanism, where, kind, scenario, expected, actual, data, result, evidence;
        /** Screenshot of the screen at the end of the case, relative to the report folder; empty for cases with no screen. */
        String shot = "";
        long millis;
    }

    private static final List<Def> defs = new ArrayList<>();
    private static final List<Row> rows = new ArrayList<>();
    private static String group = "";

    static Seen seen(String actual, String data) {
        return new Seen(actual, data);
    }

    static void group(String name) {
        group = name;
    }

    /**
     * Declares one case. The body sets up its own state, does the step, checks the outcome and the data after it
     * with the expect helpers (a failed check throws), and returns what it saw.
     */
    static void tc(String id, String mechanism, String where, String kind, String scenario, String expected, Case body) {
        Def d = new Def();
        d.group = group;
        d.id = id;
        d.mechanism = mechanism;
        d.where = where;
        d.kind = kind;
        d.scenario = scenario;
        d.expected = expected;
        d.body = body;
        defs.add(d);
    }

    /** The cases of these groups (class names), in order. */
    static List<Def> declare(List<String> groups) throws Exception {
        defs.clear();
        rows.clear();
        for (String g : groups) {
            group = g;
            Class.forName(g).getDeclaredMethod("run").invoke(null);
        }
        return new ArrayList<>(defs);
    }

    static final List<String> ALL_GROUPS =
            List.of("SecurityCasesAuth", "SecurityCasesCard", "SecurityCasesBusiness", "SecurityCasesServer");

    /** Runs one declared case on a reset reader and records its outcome. */
    static Row execute(Def d) {
        Row r = new Row();
        r.group = d.group;
        r.id = d.id;
        r.mechanism = d.mechanism;
        r.where = d.where;
        r.kind = d.kind;
        r.scenario = d.scenario;
        r.expected = d.expected;
        long t0 = System.nanoTime();
        SecurityTestSupport.EVIDENCE.setLength(0);
        try {
            SecurityTestSupport.resetReader();
            Seen s = d.body.run();
            r.actual = s.actual;
            r.data = s.data == null ? "" : s.data;
            r.result = "PASS";
        } catch (Throwable t) {
            Throwable cause = t instanceof InvocationTargetException ? t.getCause() : t;
            r.actual = String.valueOf(cause);
            r.data = "";
            r.result = "FAIL";
        }
        // A UI case photographs the screen as it ended, passed or failed, so the report shows what the user saw
        java.util.function.Function<String, String> shooter = SHOOTERS.get(d.group);
        if (shooter != null) {
            try {
                r.shot = shooter.apply(d.id);
            } catch (RuntimeException e) {
                SecurityTestSupport.note("(không chụp được màn hình: " + e + ")");
            }
        }
        r.millis = (System.nanoTime() - t0) / 1_000_000;
        r.evidence = SecurityTestSupport.EVIDENCE.toString();
        rows.add(r);
        return r;
    }

    /** Screenshot takers of the groups that drive a screen: case id to image path under the report folder. */
    static final java.util.Map<String, java.util.function.Function<String, String>> SHOOTERS = new java.util.HashMap<>();

    static List<Row> rows() {
        return rows;
    }

    public static void main(String[] args) throws Exception {
        // --only SecurityCasesCard runs one group, so a group compiles and runs without the others
        List<String> groups = ALL_GROUPS;
        String report = null;
        for (int i = 0; i < args.length; i++) {
            if (args[i].equals("--only") && i + 1 < args.length) groups = List.of(args[++i]);
            else report = args[i];
        }
        SecurityTestSupport.startBridge();
        String shown = "";
        for (Def d : declare(groups)) {
            if (!d.group.equals(shown)) {
                shown = d.group;
                System.out.println();
                System.out.println("== " + groupTitle(shown));
            }
            Row r = execute(d);
            System.out.println(r.result + " " + r.id + " [" + r.kind + "] " + r.scenario + " -> " + r.actual
                    + (r.data.isEmpty() ? "" : " | " + r.data));
        }

        long pass = rows.stream().filter(r -> r.result.equals("PASS")).count();
        long fail = rows.size() - pass;
        long valid = rows.stream().filter(r -> r.kind.equals(VALID)).count();
        System.out.println();
        System.out.println("security total=" + rows.size() + " valid=" + valid + " attack=" + (rows.size() - valid)
                + " passed=" + pass + " failed=" + fail);
        if (report != null) {
            writeMarkdown(Paths.get(report));
            SecurityHtmlReport.write(Paths.get(report.replaceAll("\\.md$", "") + ".html"), rows);
        }
        System.exit(fail == 0 && !rows.isEmpty() ? 0 : 1);
    }

    /** The heading a group gives itself in its class comment, e.g. "A. Xác thực, phiên và phân quyền". */
    static String groupTitle(String groupClass) {
        switch (groupClass) {
            case "SecurityCasesAuth": return "A. Xác thực, phiên và phân quyền";
            case "SecurityCasesCard": return "B. Cổng APDU và chip thẻ";
            case "SecurityCasesBusiness": return "C. Nghiệp vụ: thư viện, điểm danh, ví, nạp tiền, POS";
            case "SecurityCasesServer": return "D. Gia cố máy chủ cầu nối";
            case "SecurityCasesWebUi": return "E. Giao diện web console (Selenium + Chrome, có ảnh chụp)";
            default: return groupClass;
        }
    }

    static void writeMarkdown(java.nio.file.Path path) throws java.io.IOException {
        long pass = rows.stream().filter(r -> r.result.equals("PASS")).count();
        long valid = rows.stream().filter(r -> r.kind.equals(VALID)).count();
        Files.write(path, markdown(pass, rows.size() - pass, valid).getBytes(StandardCharsets.UTF_8));
    }

    private static String markdown(long pass, long fail, long valid) {
        StringBuilder sb = new StringBuilder();
        sb.append("# Kết quả kiểm thử bảo mật tự động\n\n");
        sb.append("Tệp này do `bridge-server/run-security-tests.bat` (hoặc `gradlew -p bridge-server securityTest`) sinh ra; chạy lại để cập nhật, không sửa tay.\n\n");
        sb.append("- Thời điểm chạy: ").append(java.time.LocalDateTime.now().withNano(0)).append("\n");
        sb.append("- Môi trường: BridgeServer chạy trong tiến trình kiểm thử với CSDL SQLite mới trong thư mục tạm, ")
                .append("thẻ mô phỏng `VirtualSmartCardEmulator` trên đầu đọc, gọi HTTP thật tới các endpoint.\n");
        sb.append("- Tổng: ").append(rows.size()).append(" ca (").append(valid).append(" hợp lệ, ")
                .append(rows.size() - valid).append(" vi phạm). PASS ").append(pass).append(", FAIL ").append(fail).append(".\n\n");
        sb.append("| ID | Cơ chế | Nơi thực thi | Loại | Kịch bản | Kết quả mong đợi | Kết quả thực tế | Dữ liệu sau thao tác | KQ |\n");
        sb.append("|---|---|---|---|---|---|---|---|---|\n");
        for (Row r : rows) {
            sb.append("| ").append(String.join(" | ", cell(r.id), cell(r.mechanism), cell(r.where), cell(r.kind),
                    cell(r.scenario), cell(r.expected), cell(r.actual), cell(r.data), r.result)).append(" |\n");
        }
        return sb.toString();
    }

    private static String cell(String s) {
        return s == null ? "" : s.replace("|", "\\|").replace("\r", " ").replace("\n", " ");
    }
}
