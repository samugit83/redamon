package test.brackmoor.web;

import freemarker.core.HTMLOutputFormat;
import freemarker.template.Configuration;
import freemarker.template.Template;
import freemarker.template.TemplateException;
import freemarker.template.TemplateExceptionHandler;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.io.StringWriter;
import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import test.brackmoor.support.Access;
import test.brackmoor.support.Html;

/** Notices for the board and placards for the shelves. */
@Controller
public class PrintController {

    private final Access access;
    private final Configuration press = new Configuration(Configuration.VERSION_2_3_34);

    PrintController(Access access) {
        this.access = access;
        press.setOutputFormat(HTMLOutputFormat.INSTANCE);
        press.setTemplateExceptionHandler(TemplateExceptionHandler.RETHROW_HANDLER);
        press.setLogTemplateExceptions(false);
    }

    @GetMapping("/print")
    ResponseEntity<String> room(HttpServletRequest request) {
        if (!access.signedIn(request)) {
            return Html.go("/login");
        }
        return Html.page("Print room", "<h2>Notices for the board</h2><ul><li><a href=\"/print/notice?heading=Stock+count+on+Friday\">Stock count on Friday</a></li>"
                + "<li><a href=\"/print/notice?heading=Gate+2+closed\">Gate 2 closed</a></li></ul><h2>Placards for the shelves</h2><ul>"
                + "<li><a href=\"/print/placard?heading=Heavy+castings\">Heavy castings</a></li><li><a href=\"/print/placard?heading=Return+here\">Return here</a></li></ul>"
                + "<p><a href=\"/logout\">Sign out</a></p>");
    }

    @GetMapping("/print/notice")
    ResponseEntity<String> notice(HttpServletRequest request, @RequestParam(defaultValue = "Notice") String heading)
            throws IOException, TemplateException {
        if (!access.signedIn(request)) {
            return Html.go("/login");
        }
        String sheet = "<div class=\"notice\"><h2>" + heading + "</h2><p>${office}, Brackmoor</p></div>";
        return Html.page("Notice", print(sheet, Map.of("office", "The stores office")) + "<p><a href=\"/print\">Print room</a></p>");
    }

    @GetMapping("/print/placard")
    ResponseEntity<String> placard(HttpServletRequest request, @RequestParam(defaultValue = "Placard") String heading)
            throws IOException, TemplateException {
        if (!access.signedIn(request)) {
            return Html.go("/login");
        }
        return Html.page("Placard", print("<div class=\"placard\">${heading}</div>", Map.of("heading", heading)) + "<p><a href=\"/print\">Print room</a></p>");
    }

    private String print(String sheet, Map<String, String> words) throws IOException, TemplateException {
        StringWriter out = new StringWriter();
        new Template("sheet", sheet, press).process(words, out);
        return out.toString();
    }
}
