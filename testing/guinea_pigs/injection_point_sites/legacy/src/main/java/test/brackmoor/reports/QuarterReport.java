package test.brackmoor.reports;

import java.sql.SQLException;
import java.util.List;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import test.brackmoor.support.Html;
import test.brackmoor.support.Ledger;

@Controller
public class QuarterReport {

    private final Ledger ledger;

    QuarterReport(Ledger ledger) {
        this.ledger = ledger;
    }

    @GetMapping("/reports/quarter")
    ResponseEntity<String> quarter(@RequestParam(defaultValue = "2025-Q1") String period) throws SQLException {
        String[] parts = period.split("-Q");
        int year = Integer.parseInt(parts[0]);
        int quarter = Integer.parseInt(parts[1]);
        List<List<String>> rows = ledger.read("SELECT label, orders, pieces, amount FROM quarters WHERE label = ?", year + "-Q" + quarter);
        return Html.page("Quarter " + quarter + " of " + year, rows.isEmpty() ? Html.paragraphs("Nothing was booked in this quarter.")
                : Html.table(List.of("Quarter", "Orders", "Pieces", "Amount"), rows));
    }
}
