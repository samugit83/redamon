package test.brackmoor.web;

import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentSkipListMap;
import java.util.stream.Collectors;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import test.brackmoor.support.Access;
import test.brackmoor.support.Calls;
import test.brackmoor.support.Html;

/** Front page, information pages, watch list and accounts. */
@Controller
public class OfficeController {

    private final Access access;
    private final Calls calls;
    private final Map<String, String> watched = new ConcurrentSkipListMap<>(Map.of("1", "Gear pump GP-4", "2", "Bracket casting B7", "3", "Hydraulic hose 3/8"));

    OfficeController(Access access, Calls calls) {
        this.access = access;
        this.calls = calls;
    }

    @GetMapping("/")
    ResponseEntity<String> home() {
        return Html.page("Welcome", Html.paragraphs("PartsLedger knows where every bolt, seal and pump of the Brackmoor stores is, and who sold it to us.",
                "The stores office is open from 7 to 16. Orders placed before 11 leave on the same day.")
                + "<h2>Low on the shelf</h2>" + Html.table(List.of("Part", "Depot", "Pieces"), List.of(List.of("Gear pump GP-4", "Pump store", "7"),
                        List.of("Bracket casting B7", "Quay store", "31"))));
    }

    @GetMapping("/orders")
    ResponseEntity<String> orders() {
        return Html.page("Orders", Html.table(List.of("Order", "Customer", "Lines", "State"), List.of(List.of("O-5521", "Marsh Mills", "4", "packed"),
                List.of("O-5522", "Ternmouth Ferry Works", "11", "waiting for a pump"), List.of("O-5525", "Ashdale Quarry", "2", "sent"))));
    }

    @GetMapping("/help")
    ResponseEntity<String> help() {
        return Html.page("Help", "<ul><li><a href=\"/help/codes\">How codes are made</a></li><li><a href=\"/help/keys\">Keyboard keys</a></li>"
                + "<li><a href=\"/help/printing\">Printing</a></li></ul>");
    }

    @GetMapping("/help/codes")
    ResponseEntity<String> codes() {
        return Html.page("How codes are made", Html.paragraphs("Two letters for the family, a dash and four digits. BR is a bearing, HY hydraulics, FA a fastener.",
                "Suppliers start with SUP, depots with DEP."));
    }

    @GetMapping("/help/keys")
    ResponseEntity<String> keys() {
        return Html.page("Keyboard keys", Html.paragraphs("F2 opens the stock list, F5 reads it again, F9 prints."));
    }

    @GetMapping("/help/printing")
    ResponseEntity<String> printing() {
        return Html.page("Printing", Html.paragraphs("Notices use A4, placards the yellow card in the second tray."));
    }

    @GetMapping("/about")
    ResponseEntity<String> about() {
        return Html.page("About", Html.paragraphs("PartsLedger was written in 2006 for one depot and has grown with the other three.", "Version 4.8 brought the quarter reports."));
    }

    @GetMapping("/news")
    ResponseEntity<String> news() {
        return Html.page("News", Html.paragraphs("April 2025: the Quay store has a fourth bay.", "February 2025: castings are now weighed twice.",
                "December 2024: the yearly count found 99.2 percent of all parts."));
    }

    @GetMapping("/training")
    ResponseEntity<String> training() {
        return Html.page("Training", Html.paragraphs("New clerks learn the ledger in two mornings. The next course starts on the first Monday in May."));
    }

    @GetMapping("/contact")
    ResponseEntity<String> contact() {
        return Html.page("Contact", "<form method=\"post\" action=\"/contact\">Your name: <input name=\"name\"><br>Message:<br><textarea name=\"message\" rows=\"5\" cols=\"50\"></textarea><br>"
                + "<input type=\"submit\" value=\"Send\"></form>");
    }

    @PostMapping("/contact")
    ResponseEntity<String> contacted() {
        return Html.page("Contact", Html.paragraphs("Thank you. The stores office will call you."));
    }

    @GetMapping("/watchlist")
    ResponseEntity<String> watchlist() {
        return Html.page("Watch list", watched.entrySet().stream().map(e -> "<li>" + Html.esc(e.getValue()) + " <a href=\"/watchlist/delete?item=" + e.getKey() + "\">delete</a></li>")
                .collect(Collectors.joining("", "<p>We ring a bell when these run low.</p><ul>", "</ul>")));
    }

    @GetMapping("/watchlist/delete")
    ResponseEntity<String> unwatch(@RequestParam(defaultValue = "") String item) throws IOException {
        calls.add("delete");
        watched.remove(item);
        return Html.go("/watchlist");
    }

    @GetMapping("/accounts/settle")
    ResponseEntity<String> settle() {
        return Html.page("Settle an account", "<form method=\"post\" action=\"/accounts/settle\">Account: <input name=\"account\" value=\"C-118\"><br>Card number: <input name=\"card_number\"><br>"
                + "Valid until: <input name=\"card_until\"><br><input type=\"submit\" value=\"Pay\"></form>");
    }

    @PostMapping("/accounts/settle")
    ResponseEntity<String> settled() throws IOException {
        calls.add("payment");
        return Html.page("Settle an account", Html.paragraphs("Thank you. The receipt comes by post."));
    }

    @GetMapping("/login")
    ResponseEntity<String> login() {
        return signInPage(HttpStatus.OK, "");
    }

    @PostMapping("/login")
    ResponseEntity<String> signIn(@RequestParam(defaultValue = "") String user, @RequestParam(defaultValue = "") String password) throws IOException {
        calls.add("login");
        String key = access.signIn(user, password);
        if (key == null) {
            return signInPage(HttpStatus.UNAUTHORIZED, "<p>User and password do not match.</p>");
        }
        return ResponseEntity.status(HttpStatus.FOUND).header(HttpHeaders.LOCATION, "/print")
                .header(HttpHeaders.SET_COOKIE, "PLSESSION=" + key + "; Path=/; HttpOnly; SameSite=Lax").build();
    }

    @GetMapping("/logout")
    ResponseEntity<String> logout(HttpServletRequest request) throws IOException {
        calls.add("logout");
        access.signOut(request);
        return ResponseEntity.status(HttpStatus.FOUND).header(HttpHeaders.LOCATION, "/").header(HttpHeaders.SET_COOKIE, "PLSESSION=; Path=/; Max-Age=0").build();
    }

    @GetMapping("/password")
    ResponseEntity<String> password() {
        return Html.page("New password", "<form method=\"post\" action=\"/password\">User: <input name=\"user\"> <input type=\"submit\" value=\"Ask for a new password\"></form>");
    }

    @PostMapping("/password")
    ResponseEntity<String> passwordAsked() throws IOException {
        calls.add("password_reset");
        return Html.page("New password", Html.paragraphs("The stores office will hand you a slip with the new password."));
    }

    private static ResponseEntity<String> signInPage(HttpStatus status, String note) {
        return Html.page(status, "Sign in", note + "<form method=\"post\" action=\"/login\">User: <input name=\"user\"><br>Password: <input type=\"password\" name=\"password\"><br>"
                + "<input type=\"submit\" value=\"Sign in\"></form><p><a href=\"/password\">New password</a></p>");
    }
}
