import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.time.Duration;
import java.util.Map;

import org.openqa.selenium.By;
import org.openqa.selenium.JavascriptExecutor;
import org.openqa.selenium.OutputType;
import org.openqa.selenium.TakesScreenshot;
import org.openqa.selenium.WebDriver;
import org.openqa.selenium.WebElement;
import org.openqa.selenium.chrome.ChromeDriver;
import org.openqa.selenium.chrome.ChromeOptions;
import org.openqa.selenium.support.ui.ExpectedConditions;
import org.openqa.selenium.support.ui.WebDriverWait;

/**
 * E. The staff web console driven in Chrome as a person would use it: type, click, read what the page shows.
 * Every case ends with a screenshot of the page, passed or failed, which the report puts beside the case.
 */
final class SecurityCasesWebUi extends SecurityCaseBase {
    private static final String WHERE_LOGIN = "Web console (console.js doStaffLogin) + BridgeServer POST /api/auth/admin-login";
    private static WebDriver driver;

    static void run() {
        SecurityAcceptanceTest.SHOOTERS.put("SecurityCasesWebUi", SecurityCasesWebUi::shot);

        tc("E-01", "Đăng nhập web console bằng tài khoản cán bộ", WHERE_LOGIN, VALID,
                "Mở web console, nhập đúng tên đăng nhập và mật khẩu của ADMIN, bấm Đăng nhập",
                "Hộp đăng nhập đóng, vào màn hình quản trị, trình duyệt giữ token phiên", () -> {
                    account("ui_admin", "ADMIN");
                    openConsole();
                    login("ui_admin", SecurityTestSupport.STAFF_PASSWORD);
                    web().until(ExpectedConditions.invisibilityOfElementLocated(By.id("webLoginUser")));
                    if (token().isEmpty()) throw new AssertionError("không có token trong sessionStorage");
                    return seen("Đăng nhập thành công, vào màn hình quản trị", "sessionStorage giữ token phiên của ui_admin");
                });

        tc("E-02", "Đăng nhập web console bằng tài khoản cán bộ", WHERE_LOGIN, ATTACK,
                "Nhập đúng tên đăng nhập ADMIN nhưng sai mật khẩu, bấm Đăng nhập",
                "Báo lỗi trên hộp đăng nhập, không vào được, không có token", () -> {
                    account("ui_admin", "ADMIN");
                    openConsole();
                    login("ui_admin", "Sai-Mat-Khau-9");
                    String msg = loginError();
                    if (!token().isEmpty()) throw new AssertionError("có token dù sai mật khẩu");
                    if (!driver.findElement(By.id("webLoginUser")).isDisplayed()) throw new AssertionError("hộp đăng nhập đã đóng");
                    return seen("Hiện lỗi: " + msg, "Không có token, hộp đăng nhập vẫn mở");
                });

        tc("E-03", "Phân quyền giao diện theo vai trò", "Web console (console.js getAllowedTabs, switchTab)", ATTACK,
                "Đăng nhập bằng tài khoản THỦ THƯ rồi tự gọi switchTab('database') để mở trang Cơ sở dữ liệu",
                "Chỉ có tab Quầy thư viện; trang Cơ sở dữ liệu không mở", () -> {
                    account("ui_librarian", "LIBRARIAN");
                    openConsole();
                    login("ui_librarian", SecurityTestSupport.STAFF_PASSWORD);
                    web().until(ExpectedConditions.invisibilityOfElementLocated(By.id("webLoginUser")));
                    js("switchTab('database')");
                    SecurityTestSupport.note("UI  gọi switchTab('database') từ DevTools");
                    boolean dbShown = driver.findElement(By.id("tab-btn-database")).isDisplayed();
                    String active = String.valueOf(js("var b=document.querySelector('.tab-btn.active');return b?b.id:''"));
                    if (dbShown || active.equals("tab-btn-database")) throw new AssertionError("mở được Cơ sở dữ liệu, tab " + active);
                    return seen("Tab đang mở: " + active + ", nút Cơ sở dữ liệu bị ẩn", "Không đọc được dữ liệu nào của trang CSDL");
                });

        tc("E-04", "Khóa đăng nhập sau 5 lần sai mật khẩu", WHERE_LOGIN + " (adminLoginFailures)", ATTACK,
                "Nhập sai mật khẩu 5 lần liên tiếp, lần thứ 6 nhập đúng mật khẩu",
                "Lần thứ 6 vẫn bị từ chối, báo tài khoản tạm khóa, không có token", () -> {
                    account("ui_lock", "ADMIN");
                    ((Map<?, ?>) SecurityTestSupport.field("adminLoginFailures").get(null)).clear();
                    openConsole();
                    try {
                        for (int i = 1; i <= 5; i++) {
                            login("ui_lock", "Sai-Mat-Khau-" + i);
                            loginError();
                        }
                        login("ui_lock", SecurityTestSupport.STAFF_PASSWORD);
                        String msg = loginError();
                        if (!token().isEmpty()) throw new AssertionError("đăng nhập được dù đang bị khóa");
                        return seen("Lần 6 đúng mật khẩu vẫn bị chặn: " + msg, "Không có token; tài khoản khóa 5 phút");
                    } finally {
                        // The lock must not spill into the cases after this one
                        ((Map<?, ?>) SecurityTestSupport.field("adminLoginFailures").get(null)).clear();
                    }
                });
    }

    // ---- browser ------------------------------------------------------------------------------------------------

    private static WebDriverWait web() {
        if (driver == null) {
            ChromeOptions o = new ChromeOptions();
            o.addArguments("--headless=new", "--window-size=1366,860", "--lang=vi", "--force-device-scale-factor=1");
            driver = new ChromeDriver(o);
        }
        return new WebDriverWait(driver, Duration.ofSeconds(8));
    }

    static void quit() {
        if (driver != null) {
            driver.quit();
            driver = null;
        }
    }

    private static Object js(String script) {
        return ((JavascriptExecutor) driver).executeScript(script);
    }

    /** A fresh console page with no staff session. */
    private static void openConsole() throws Exception {
        String url = "http://127.0.0.1:" + SecurityTestSupport.port() + "/";
        web();
        driver.get(url);
        js("sessionStorage.clear()");
        driver.navigate().refresh();
        web().until(ExpectedConditions.visibilityOfElementLocated(By.id("webLoginUser")));
        SecurityTestSupport.note("UI  mở " + url);
    }

    private static void login(String user, String password) {
        WebElement u = driver.findElement(By.id("webLoginUser"));
        WebElement p = driver.findElement(By.id("webLoginPass"));
        u.clear();
        u.sendKeys(user);
        p.clear();
        p.sendKeys(password);
        js("document.getElementById('webLoginErr').style.display='none'");
        driver.findElement(By.xpath("//button[@onclick='doStaffLogin()']")).click();
        SecurityTestSupport.note("UI  nhập tên '" + user + "', mật khẩu " + "*".repeat(password.length()) + ", bấm Đăng nhập");
    }

    /** The error the login box shows after a click, waiting for it to appear. */
    private static String loginError() {
        WebElement err;
        try {
            err = web().until(ExpectedConditions.visibilityOfElementLocated(By.id("webLoginErr")));
        } catch (org.openqa.selenium.TimeoutException e) {
            throw new AssertionError("Trang không hiện thông báo lỗi nào sau 8 giây");
        }
        SecurityTestSupport.note("UI  trang báo: " + err.getText());
        return err.getText();
    }

    private static String token() {
        Object t = js("return sessionStorage.getItem('smartid_staff_token')||''");
        return t == null ? "" : t.toString();
    }

    /** A staff account with this role and password STAFF_PASSWORD, not logged in. */
    private static void account(String user, String role) throws Exception {
        SecurityTestSupport.exec("DELETE FROM admin_accounts WHERE username = '" + user + "'");
        String salt = DatabaseManager.generateSalt();
        SecurityTestSupport.exec("INSERT INTO admin_accounts (username, password_hash, salt, full_name, role) VALUES ('" + user + "', '"
                + DatabaseManager.hashPassword(SecurityTestSupport.STAFF_PASSWORD, salt) + "', '" + salt + "', 'Cán bộ giao diện', '" + role + "')");
    }

    /** Saves the page as it is now to anh/<id>.png in the report folder. */
    private static String shot(String id) {
        if (driver == null) return "";
        try {
            Path dir = Paths.get(System.getProperty("security.report.dir", "security-report"), "anh");
            Files.createDirectories(dir);
            Path tmp = ((TakesScreenshot) driver).getScreenshotAs(OutputType.FILE).toPath();
            Files.copy(tmp, dir.resolve(id + ".png"), StandardCopyOption.REPLACE_EXISTING);
            return "anh/" + id + ".png";
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}
