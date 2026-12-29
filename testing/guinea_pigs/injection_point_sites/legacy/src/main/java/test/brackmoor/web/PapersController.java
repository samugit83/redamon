package test.brackmoor.web;

import java.util.List;
import java.util.Map;
import javax.xml.xpath.XPathExpressionException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import test.brackmoor.support.Html;
import test.brackmoor.support.Papers;

/** The library and the customs desk. */
@Controller
public class PapersController {

    private final Papers papers;

    PapersController(Papers papers) {
        this.papers = papers;
    }

    @GetMapping("/library")
    ResponseEntity<String> library() {
        return Html.page("Library", "<ul><li><a href=\"/standards/search\">Works standards</a></li><li><a href=\"/manuals/search\">Machine manuals</a></li></ul>");
    }

    @GetMapping("/standards/search")
    ResponseEntity<String> standards(@RequestParam(defaultValue = "") String title) {
        String form = Html.form("get", "/standards/search", "Words in the title", "title", title, "Search");
        try {
            return result("Works standards", form, List.of("Number", "Title", "Year"),
                    papers.find(papers.standards(), "//standard[contains(title, '" + title + "')]", Map.of()));
        } catch (XPathExpressionException problem) {
            return Html.page(HttpStatus.INTERNAL_SERVER_ERROR, "Works standards",
                    form + "<p>The list could not be read: " + Html.esc(problem.getMessage()) + "</p>");
        }
    }

    @GetMapping("/manuals/search")
    ResponseEntity<String> manuals(@RequestParam(defaultValue = "") String title) throws XPathExpressionException {
        return result("Machine manuals", Html.form("get", "/manuals/search", "Words in the title", "title", title, "Search"),
                List.of("Number", "Title", "Shelf"), papers.find(papers.manuals(), "//manual[contains(title, $title)]", Map.of("title", title)));
    }

    @GetMapping("/customs")
    ResponseEntity<String> customs() {
        return Html.page("Customs", "<ul><li><a href=\"/tariffs/lookup\">Customs tariffs</a></li><li><a href=\"/carriage/lookup\">Carriage zones</a></li></ul>");
    }

    @GetMapping("/tariffs/lookup")
    ResponseEntity<String> tariffForm() {
        return Html.page("Customs tariffs", Html.form("post", "/tariffs/lookup", "Tariff code", "code", "8482", "Look up"));
    }

    @PostMapping("/tariffs/lookup")
    ResponseEntity<String> tariff(@RequestParam(defaultValue = "") String code) {
        List<List<String>> rows;
        try {
            rows = papers.find(papers.tariffs(), "//tariff[@code='" + code + "']", Map.of());
        } catch (XPathExpressionException none) {
            rows = List.of();
        }
        return result("Customs tariffs", Html.form("post", "/tariffs/lookup", "Tariff code", "code", code, "Look up"),
                List.of("Code", "Goods", "Percent"), rows);
    }

    @GetMapping("/carriage/lookup")
    ResponseEntity<String> carriageForm() {
        return Html.page("Carriage zones", Html.form("post", "/carriage/lookup", "Zone", "code", "Z2", "Look up"));
    }

    @PostMapping("/carriage/lookup")
    ResponseEntity<String> carriage(@RequestParam(defaultValue = "") String code) throws XPathExpressionException {
        return result("Carriage zones", Html.form("post", "/carriage/lookup", "Zone", "code", code, "Look up"),
                List.of("Zone", "Towns", "Price"), papers.find(papers.carriage(), "//zone[@code=$code]", Map.of("code", code)));
    }

    private static ResponseEntity<String> result(String title, String form, List<String> head, List<List<String>> rows) {
        return Html.page(title, form + (rows.isEmpty() ? Html.paragraphs("No entry.") : Html.table(head, rows)));
    }
}
