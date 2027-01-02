package test.brackmoor.support;

import java.util.List;
import java.util.stream.Collectors;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.util.HtmlUtils;

/** The frame of every page and a few pieces to fill it with. */
public final class Html {

    private static final String MENU = """
            <a href="/stock">Stock</a> <a href="/suppliers">Suppliers</a> <a href="/depots">Depots</a> \
            <a href="/orders">Orders</a> <a href="/reports">Reports</a> <a href="/library">Library</a> \
            <a href="/customs">Customs</a> <a href="/print">Print room</a> <a href="/services">Interfaces</a> \
            <a href="/watchlist">Watch list</a> <a href="/help">Help</a>""";

    private Html() {
    }

    public static String esc(Object text) {
        return HtmlUtils.htmlEscape(String.valueOf(text));
    }

    public static ResponseEntity<String> page(String title, String body) {
        return page(HttpStatus.OK, title, body);
    }

    public static ResponseEntity<String> page(HttpStatus status, String title, String body) {
        String html = "<html><head><title>PartsLedger - " + esc(title) + "</title><link rel=\"stylesheet\" href=\"/ledger.css\"></head><body>"
                + "<table class=\"frame\"><tr><td class=\"head\"><a href=\"/\">PartsLedger 4.8</a> <span>Brackmoor Stores and Parts</span></td></tr>"
                + "<tr><td class=\"menu\">" + MENU + "</td></tr><tr><td class=\"main\"><h1>" + esc(title) + "</h1>" + body + "</td></tr>"
                + "<tr><td class=\"foot\"><a href=\"/about\">About</a> | <a href=\"/news\">News</a> | <a href=\"/training\">Training</a> | "
                + "<a href=\"/contact\">Contact</a> | <a href=\"/accounts/settle\">Settle an account</a> | <a href=\"/login\">Sign in</a></td></tr></table></body></html>";
        return ResponseEntity.status(status).contentType(new MediaType("text", "html", java.nio.charset.StandardCharsets.UTF_8)).body(html);
    }

    public static ResponseEntity<String> go(String where) {
        return ResponseEntity.status(HttpStatus.FOUND).header(HttpHeaders.LOCATION, where).build();
    }

    public static String paragraphs(String... lines) {
        return List.of(lines).stream().map(line -> "<p>" + esc(line) + "</p>").collect(Collectors.joining());
    }

    public static String table(List<String> head, List<List<String>> rows) {
        String top = head.stream().map(cell -> "<th>" + esc(cell) + "</th>").collect(Collectors.joining("", "<tr>", "</tr>"));
        return rows.stream()
                .map(row -> row.stream().map(cell -> "<td>" + esc(cell) + "</td>").collect(Collectors.joining("", "<tr>", "</tr>")))
                .collect(Collectors.joining("", "<table class=\"list\">" + top, "</table>"));
    }

    public static String form(String method, String action, String label, String name, String value, String button) {
        return "<form method=\"" + method + "\" action=\"" + action + "\">" + esc(label) + ": <input name=\"" + name + "\" value=\"" + esc(value)
                + "\" size=\"30\"> <input type=\"submit\" value=\"" + esc(button) + "\"></form>";
    }
}
