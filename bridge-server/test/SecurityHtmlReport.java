import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/**
 * A self-contained HTML page of a security run: totals, a pass bar, filters, and one row per case that opens to
 * show what was expected, what came back, the data after the step and the requests and card commands it sent.
 */
final class SecurityHtmlReport {
    private SecurityHtmlReport() {
    }

    static void write(Path path, List<SecurityAcceptanceTest.Row> rows) throws IOException {
        long pass = rows.stream().filter(r -> "PASS".equals(r.result)).count();
        long fail = rows.size() - pass;
        long valid = rows.stream().filter(r -> SecurityAcceptanceTest.VALID.equals(r.kind)).count();
        long ms = rows.stream().mapToLong(r -> r.millis).sum();
        double pct = rows.isEmpty() ? 0 : 100.0 * pass / rows.size();
        StringBuilder sb = new StringBuilder();
        sb.append("<!DOCTYPE html><html lang=\"vi\"><head><meta charset=\"utf-8\">")
                .append("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
                .append("<title>Kết quả kiểm thử bảo mật SmartStudentID</title><style>").append(CSS).append("</style></head><body>");
        sb.append("<header><h1>Kết quả kiểm thử bảo mật tự động</h1><p>SmartStudentID · BridgeServer + thẻ mô phỏng · ")
                .append(esc(java.time.LocalDateTime.now().withNano(0).toString().replace('T', ' ')))
                .append(" · ").append(ms / 1000.0).append(" s</p></header>");
        sb.append("<section class=\"tiles\">")
                .append(tile("Tổng số ca", rows.size(), ""))
                .append(tile("PASS", pass, "ok"))
                .append(tile("FAIL", fail, fail > 0 ? "bad" : ""))
                .append(tile("Ca hợp lệ", valid, ""))
                .append(tile("Ca vi phạm", rows.size() - valid, ""))
                .append("</section>");
        sb.append("<div class=\"bar\" title=\"").append(String.format("%.1f", pct)).append("% PASS\"><span style=\"width:")
                .append(String.format(java.util.Locale.ROOT, "%.2f", pct)).append("%\"></span></div>");
        sb.append("<nav><button data-f=\"all\" class=\"on\">Tất cả</button><button data-f=\"FAIL\">Chỉ FAIL</button>")
                .append("<button data-f=\"Vi phạm\">Ca vi phạm</button><button data-f=\"Hợp lệ\">Ca hợp lệ</button>")
                .append("<input id=\"q\" placeholder=\"Tìm theo mã, cơ chế, mã lỗi…\"><button id=\"open\">Mở hết</button></nav>");
        String group = null;
        for (SecurityAcceptanceTest.Row r : rows) {
            if (!r.group.equals(group)) {
                if (group != null) sb.append("</tbody></table>");
                group = r.group;
                long gp = rows.stream().filter(x -> x.group.equals(r.group) && "PASS".equals(x.result)).count();
                long gn = rows.stream().filter(x -> x.group.equals(r.group)).count();
                sb.append("<h2>").append(esc(SecurityAcceptanceTest.groupTitle(group))).append(" <small>")
                        .append(gp).append("/").append(gn).append(" PASS</small></h2>");
                sb.append("<table><thead><tr><th>KQ</th><th>ID</th><th>Loại</th><th>Cơ chế</th><th>Kịch bản</th>")
                        .append("<th>Mong đợi</th><th>Thực tế</th></tr></thead><tbody>");
            }
            boolean ok = "PASS".equals(r.result);
            sb.append("<tr class=\"case ").append(ok ? "pass" : "fail").append("\" data-kind=\"").append(esc(r.kind))
                    .append("\" data-result=\"").append(r.result).append("\">")
                    .append("<td><span class=\"badge ").append(ok ? "ok" : "bad").append("\">").append(ok ? "✔ PASS" : "✘ FAIL")
                    .append("</span></td><td class=\"id\">").append(esc(r.id)).append(r.shot.isEmpty() ? "" : " <span title=\"Có ảnh chụp màn hình\">📷</span>")
                    .append("</td><td><span class=\"kind ")
                    .append(SecurityAcceptanceTest.VALID.equals(r.kind) ? "valid" : "attack").append("\">").append(esc(r.kind))
                    .append("</span></td><td>").append(esc(r.mechanism)).append("</td><td>").append(esc(r.scenario))
                    .append("</td><td>").append(esc(r.expected)).append("</td><td class=\"actual\">").append(esc(r.actual))
                    .append("</td></tr>");
            sb.append("<tr class=\"detail\"><td colspan=\"7\"><dl><dt>Nơi thực thi</dt><dd>").append(esc(r.where))
                    .append("</dd><dt>Dữ liệu sau thao tác</dt><dd>").append(esc(r.data.isEmpty() ? "—" : r.data))
                    .append("</dd><dt>Thời gian</dt><dd>").append(r.millis).append(" ms</dd></dl>")
                    .append(r.shot.isEmpty() ? "" : "<a class=\"shot\" href=\"" + esc(r.shot) + "\" target=\"_blank\"><img loading=\"lazy\" src=\""
                            + esc(r.shot) + "\" alt=\"Màn hình lúc kết thúc ca " + esc(r.id) + "\"><span>Màn hình lúc kết thúc ca "
                            + esc(r.id) + " (" + r.result + ") · bấm để xem cỡ thật</span></a>")
                    .append("<pre>")
                    .append(esc(r.evidence.isEmpty() ? "(ca này gọi thẳng hàm của máy chủ, không có request HTTP)" : r.evidence))
                    .append("</pre></td></tr>");
        }
        if (group != null) sb.append("</tbody></table>");
        sb.append("<script>").append(JS).append("</script></body></html>");
        Files.write(path, sb.toString().getBytes(StandardCharsets.UTF_8));
    }

    private static String tile(String label, long n, String cls) {
        return "<div class=\"tile " + cls + "\"><b>" + n + "</b><span>" + esc(label) + "</span></div>";
    }

    static String esc(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }

    private static final String CSS = String.join("",
            "*{box-sizing:border-box}body{font:14px/1.45 'Segoe UI',system-ui,sans-serif;margin:0;padding:24px 32px;",
            "background:#f6f7f9;color:#1d2433}header h1{margin:0;font-size:24px}header p{margin:4px 0 16px;color:#5b6475}",
            ".tiles{display:flex;gap:12px;flex-wrap:wrap}.tile{background:#fff;border:1px solid #e2e5ea;border-radius:10px;",
            "padding:12px 18px;min-width:130px}.tile b{display:block;font-size:28px}.tile span{color:#5b6475}",
            ".tile.ok b{color:#1a7f37}.tile.bad{border-color:#d1242f;background:#fff5f5}.tile.bad b{color:#d1242f}",
            ".bar{height:10px;background:#d1242f;border-radius:5px;margin:16px 0;overflow:hidden}",
            ".bar span{display:block;height:100%;background:#1a7f37}",
            "nav{display:flex;gap:8px;margin:8px 0 4px;flex-wrap:wrap}nav button{border:1px solid #c9ced6;background:#fff;",
            "border-radius:6px;padding:6px 12px;cursor:pointer}nav button.on{background:#1d2433;color:#fff}",
            "nav input{flex:1;min-width:220px;padding:6px 10px;border:1px solid #c9ced6;border-radius:6px}",
            "h2{font-size:17px;margin:26px 0 8px}h2 small{color:#5b6475;font-weight:400}",
            "table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e2e5ea}",
            "th{background:#eef0f3;text-align:left;padding:7px 8px;font-weight:600}",
            "td{padding:7px 8px;border-top:1px solid #eef0f3;vertical-align:top}tr.case{cursor:pointer}",
            "tr.case:hover{background:#f3f6fb}tr.fail{background:#fff1f1}td.id{font-weight:600;white-space:nowrap}",
            "td.actual{font-family:Consolas,monospace;font-size:12.5px}",
            ".badge{display:inline-block;padding:2px 8px;border-radius:10px;font-weight:600;font-size:12px;white-space:nowrap}",
            ".badge.ok{background:#dafbe1;color:#1a7f37}.badge.bad{background:#ffd8d8;color:#b4141e}",
            ".kind{font-size:12px;padding:1px 6px;border-radius:4px;white-space:nowrap}",
            ".kind.valid{background:#e7f0ff;color:#1f4fae}.kind.attack{background:#fff0e0;color:#a24a00}",
            "tr.detail{display:none}tr.detail.show{display:table-row}tr.detail td{background:#fbfcfd}",
            "dl{display:grid;grid-template-columns:160px 1fr;margin:4px 0 8px}dt{color:#5b6475}dd{margin:0}",
            "pre{background:#111827;color:#d1d5db;padding:10px 12px;border-radius:6px;overflow:auto;max-height:360px;",
            "font-size:12px;white-space:pre-wrap;word-break:break-all;margin:0}",
            "a.shot{display:block;margin:0 0 10px;color:#5b6475;text-decoration:none;font-size:12px}",
            "a.shot img{display:block;max-width:760px;width:100%;border:1px solid #c9ced6;border-radius:6px;margin-bottom:4px}");

    private static final String JS = String.join("",
            "var f='all';function apply(){var q=document.getElementById('q').value.toLowerCase();",
            "document.querySelectorAll('tr.case').forEach(function(r){var m=(f==='all'||r.dataset.result===f||r.dataset.kind===f)",
            "&&r.textContent.toLowerCase().indexOf(q)>=0;r.style.display=m?'':'none';if(!m)r.nextSibling.classList.remove('show');});",
            "document.querySelectorAll('table').forEach(function(t){var any=[].some.call(t.querySelectorAll('tr.case'),",
            "function(r){return r.style.display!=='none'});t.style.display=any?'':'none';t.previousSibling.style.display=any?'':'none';});}",
            "document.querySelectorAll('nav button[data-f]').forEach(function(b){b.onclick=function(){",
            "document.querySelectorAll('nav button[data-f]').forEach(function(x){x.classList.remove('on')});",
            "b.classList.add('on');f=b.dataset.f;apply();};});document.getElementById('q').oninput=apply;",
            "document.querySelectorAll('tr.case').forEach(function(r){r.onclick=function(){r.nextSibling.classList.toggle('show');};});",
            "document.getElementById('open').onclick=function(){document.querySelectorAll('tr.case').forEach(function(r){",
            "if(r.style.display!=='none')r.nextSibling.classList.add('show');});};",
            "document.querySelectorAll('tr.fail').forEach(function(r){r.nextSibling.classList.add('show');});",
            "if(location.hash==='#fail'){document.querySelector('nav button[data-f=FAIL]').click();}",
            "if(location.hash.indexOf('#q=')===0){document.getElementById('q').value=decodeURIComponent(location.hash.slice(3));",
            "apply();document.getElementById('open').click();}");
}
