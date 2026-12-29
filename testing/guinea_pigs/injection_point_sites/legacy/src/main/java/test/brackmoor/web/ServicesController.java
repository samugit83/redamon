package test.brackmoor.web;

import jakarta.servlet.http.HttpServletRequest;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.util.List;
import java.util.stream.Collectors;
import javax.xml.parsers.ParserConfigurationException;
import org.springframework.core.io.ClassPathResource;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;
import org.xml.sax.SAXException;
import test.brackmoor.support.Html;
import test.brackmoor.support.Ledger;
import test.brackmoor.support.Papers;

/** Interfaces for the systems of our customers. */
@Controller
public class ServicesController {

    private static final String NAMESPACE = "http://brackmoor.test/stock";
    private static final MediaType XML = new MediaType("text", "xml", StandardCharsets.UTF_8);
    private final Ledger ledger;

    ServicesController(Ledger ledger) {
        this.ledger = ledger;
    }

    @GetMapping("/services")
    ResponseEntity<String> list() {
        return Html.page("Interfaces", Html.table(List.of("Service", "For"), List.of(List.of("StockService", "Stock levels and depots"),
                List.of("ReturnsService", "Returned goods")))
                + "<p>Descriptions: <a href=\"/services/StockService?wsdl\">StockService</a> | <a href=\"/services/ReturnsService?wsdl\">ReturnsService</a></p>");
    }

    @GetMapping("/services/StockService")
    ResponseEntity<String> stock(HttpServletRequest request) throws IOException {
        if (request.getParameterMap().keySet().stream().noneMatch("wsdl"::equalsIgnoreCase)) {
            return Html.page("StockService", Html.paragraphs("Send a SOAP message to this address. It answers GetStockLevel and ListDepots."));
        }
        String host = request.getHeader("Host") == null ? "ledger.brackmoor.test" : request.getHeader("Host");
        String wsdl = new ClassPathResource("data/stock.wsdl").getContentAsString(StandardCharsets.UTF_8);
        return ResponseEntity.ok().contentType(XML).body(wsdl.replace("@address@", Html.esc("http://" + host + "/services/StockService")));
    }

    @PostMapping("/services/StockService")
    ResponseEntity<String> call(HttpServletRequest request) throws IOException, SQLException, ParserConfigurationException {
        Element root;
        try {
            root = Papers.parser().parse(new ByteArrayInputStream(request.getInputStream().readAllBytes())).getDocumentElement();
        } catch (SAXException unreadable) {
            return fault("The message is not readable XML.");
        }
        NodeList level = root.getElementsByTagNameNS(NAMESPACE, "GetStockLevel");
        if (level.getLength() > 0) {
            NodeList part = ((Element) level.item(0)).getElementsByTagNameNS("*", "part");
            List<List<String>> rows = part.getLength() == 0 ? List.of()
                    : ledger.read("SELECT name, depot, pieces FROM stock WHERE part = ?", part.item(0).getTextContent().strip());
            if (rows.isEmpty()) {
                return fault("There is no such part.");
            }
            List<String> row = rows.get(0);
            return envelope(HttpStatus.OK, "<s:GetStockLevelResponse xmlns:s=\"" + NAMESPACE + "\"><s:name>" + Html.esc(row.get(0)) + "</s:name><s:depot>"
                    + Html.esc(row.get(1)) + "</s:depot><s:pieces>" + Html.esc(row.get(2)) + "</s:pieces></s:GetStockLevelResponse>");
        }
        if (root.getElementsByTagNameNS(NAMESPACE, "ListDepots").getLength() > 0) {
            String depots = ledger.read("SELECT name FROM depots ORDER BY code").stream()
                    .map(row -> "<s:depot>" + Html.esc(row.get(0)) + "</s:depot>").collect(Collectors.joining());
            return envelope(HttpStatus.OK, "<s:ListDepotsResponse xmlns:s=\"" + NAMESPACE + "\">" + depots + "</s:ListDepotsResponse>");
        }
        return fault("The message names no known operation.");
    }

    @GetMapping("/services/ReturnsService")
    ResponseEntity<String> returns() {
        return Html.page("ReturnsService", Html.paragraphs("Returned goods are booked by the stores office since version 4.6.",
                "Write the order number on the parcel and leave it at the North yard."));
    }

    private static ResponseEntity<String> fault(String text) {
        return envelope(HttpStatus.INTERNAL_SERVER_ERROR, "<soap:Fault><faultcode>soap:Client</faultcode><faultstring>" + text + "</faultstring></soap:Fault>");
    }

    private static ResponseEntity<String> envelope(HttpStatus status, String content) {
        return ResponseEntity.status(status).contentType(XML).body("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                + "<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\"><soap:Body>" + content + "</soap:Body></soap:Envelope>");
    }
}
