import static org.junit.jupiter.api.DynamicContainer.dynamicContainer;
import static org.junit.jupiter.api.DynamicTest.dynamicTest;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicNode;
import org.junit.jupiter.api.TestFactory;

/**
 * The security acceptance suite as JUnit 5 tests: one test per case, grouped A to D, so a test runner shows each
 * one green or red, with what was expected, what came back and the requests it sent.
 */
@DisplayName("Kiểm thử bảo mật SmartStudentID")
class SecuritySuiteTest {

    /** The four groups plus the web console UI cases, which need Selenium and so run only under Gradle. */
    private static final List<String> WITH_UI = new ArrayList<>(SecurityAcceptanceTest.ALL_GROUPS);

    static {
        WITH_UI.add("SecurityCasesWebUi");
    }

    @TestFactory
    @DisplayName("Các ca kiểm thử bảo mật")
    Stream<DynamicNode> securityCases() throws Exception {
        SecurityTestSupport.startBridge();
        Map<String, List<SecurityAcceptanceTest.Def>> byGroup = new LinkedHashMap<>();
        for (SecurityAcceptanceTest.Def d : SecurityAcceptanceTest.declare(WITH_UI)) {
            byGroup.computeIfAbsent(d.group, g -> new ArrayList<>()).add(d);
        }
        return byGroup.entrySet().stream().map(e -> dynamicContainer(SecurityAcceptanceTest.groupTitle(e.getKey()),
                e.getValue().stream().map(d -> dynamicTest(d.id + " [" + d.kind + "] " + d.scenario, () -> check(d)))));
    }

    private static void check(SecurityAcceptanceTest.Def d) {
        SecurityAcceptanceTest.Row r = SecurityAcceptanceTest.execute(d);
        String detail = "Cơ chế: " + d.mechanism + "\nNơi thực thi: " + d.where + "\nMong đợi: " + d.expected
                + "\nThực tế: " + r.actual + "\nDữ liệu sau thao tác: " + r.data + "\n\nBằng chứng:\n" + r.evidence;
        System.out.println(detail);
        if (!"PASS".equals(r.result)) throw new AssertionError(d.id + " FAIL\n" + detail);
    }

    @AfterAll
    static void writeReports() throws Exception {
        SecurityCasesWebUi.quit();
        Path dir = Paths.get(System.getProperty("security.report.dir", "security-report"));
        Files.createDirectories(dir);
        SecurityAcceptanceTest.writeMarkdown(dir.resolve("ket-qua-kiem-thu-bao-mat.md"));
        SecurityHtmlReport.write(dir.resolve("index.html"), SecurityAcceptanceTest.rows());
    }
}
