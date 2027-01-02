package test.brackmoor.web;

import java.sql.SQLException;
import java.util.List;
import java.util.stream.Collectors;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import test.brackmoor.support.Html;
import test.brackmoor.support.Ledger;

/** Stock, suppliers, depots and the yearly report. */
@Controller
public class StoresController {

    private final Ledger ledger;

    StoresController(Ledger ledger) {
        this.ledger = ledger;
    }

    @GetMapping("/stock")
    ResponseEntity<String> stock() throws SQLException {
        return Html.page("Stock", Html.table(List.of("Part", "Name", "Depot", "Pieces"),
                ledger.read("SELECT part, name, depot, pieces FROM stock ORDER BY part")));
    }

    @GetMapping("/suppliers")
    ResponseEntity<String> suppliers() throws SQLException {
        return Html.page("Suppliers", links("/suppliers/item?code=", ledger.read("SELECT code, name FROM suppliers ORDER BY code")));
    }

    @GetMapping("/suppliers/item")
    ResponseEntity<String> supplier(@RequestParam(defaultValue = "") String code) {
        try {
            return card("Supplier", "/suppliers", List.of("Code", "Name", "Town", "Terms", "Rating"),
                    ledger.read("SELECT code, name, town, terms, rating FROM suppliers WHERE code = '" + code + "'"));
        } catch (SQLException problem) {
            return Html.page(HttpStatus.INTERNAL_SERVER_ERROR, "Supplier",
                    "<p>The ledger answered with an error:</p><pre>" + Html.esc(problem) + "</pre>");
        }
    }

    @GetMapping("/depots")
    ResponseEntity<String> depots() throws SQLException {
        return Html.page("Depots", links("/depots/item?code=", ledger.read("SELECT code, name FROM depots ORDER BY code")));
    }

    @GetMapping("/depots/item")
    ResponseEntity<String> depot(@RequestParam(defaultValue = "") String code) throws SQLException {
        return card("Depot", "/depots", List.of("Code", "Name", "Town", "Bays"),
                ledger.read("SELECT code, name, town, bays FROM depots WHERE code = ?", code));
    }

    @GetMapping("/reports")
    ResponseEntity<String> reports() {
        return Html.page("Reports", "<h2>By quarter</h2><p><a href=\"/reports/quarter?period=2025-Q1\">1st quarter 2025</a> | "
                + "<a href=\"/reports/quarter?period=2024-Q4\">4th quarter 2024</a> | <a href=\"/reports/quarter?period=2024-Q3\">3rd quarter 2024</a></p>"
                + "<h2>By year</h2><p><a href=\"/reports/yearly?year=2025\">2025</a> | <a href=\"/reports/yearly?year=2024\">2024</a></p>");
    }

    @GetMapping("/reports/yearly")
    ResponseEntity<String> yearly(@RequestParam(defaultValue = "2025") String year) throws SQLException {
        if (!year.matches("20[0-9]{2}")) {
            return Html.page(HttpStatus.BAD_REQUEST, "Yearly report", Html.paragraphs("Please choose a year from the list of reports."));
        }
        List<List<String>> rows = ledger.read("SELECT label, orders, pieces, amount FROM quarters WHERE label LIKE ? ORDER BY label", year + "-%");
        return Html.page("Year " + year, rows.isEmpty() ? Html.paragraphs("Nothing was booked in this year.")
                : Html.table(List.of("Quarter", "Orders", "Pieces", "Amount"), rows));
    }

    private static String links(String target, List<List<String>> rows) {
        return rows.stream().map(row -> "<li><a href=\"" + target + Html.esc(row.get(0)) + "\">" + Html.esc(row.get(1)) + "</a></li>")
                .collect(Collectors.joining("", "<ul>", "</ul>"));
    }

    private static ResponseEntity<String> card(String title, String back, List<String> head, List<List<String>> rows) {
        String body = rows.isEmpty() ? Html.paragraphs("The ledger has no entry with this code.") : Html.table(head, rows);
        return Html.page(title, body + "<p><a href=\"" + back + "\">Back to the list</a></p>");
    }
}
