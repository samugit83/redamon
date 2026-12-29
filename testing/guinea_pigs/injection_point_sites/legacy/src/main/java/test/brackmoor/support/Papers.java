package test.brackmoor.support;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathConstants;
import javax.xml.xpath.XPathExpressionException;
import javax.xml.xpath.XPathFactory;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;
import org.w3c.dom.Document;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.SAXException;

/** The lists that are kept as XML files. */
@Component
public class Papers {

    private final Document standards = load("standards");
    private final Document manuals = load("manuals");
    private final Document tariffs = load("tariffs");
    private final Document carriage = load("carriage");

    public Document standards() {
        return standards;
    }

    public Document manuals() {
        return manuals;
    }

    public Document tariffs() {
        return tariffs;
    }

    public Document carriage() {
        return carriage;
    }

    /** One row per element found: its attributes, then the text of its children. */
    public List<List<String>> find(Document paper, String expression, Map<String, String> variables) throws XPathExpressionException {
        XPath path = XPathFactory.newInstance().newXPath();
        path.setXPathVariableResolver(name -> variables.get(name.getLocalPart()));
        List<List<String>> rows = new ArrayList<>();
        synchronized (paper) {
            NodeList found = (NodeList) path.evaluate(expression, paper, XPathConstants.NODESET);
            for (int i = 0; i < found.getLength(); i++) {
                List<String> row = new ArrayList<>();
                Node node = found.item(i);
                for (int a = 0; node.getAttributes() != null && a < node.getAttributes().getLength(); a++) {
                    row.add(node.getAttributes().item(a).getNodeValue());
                }
                NodeList children = node.getChildNodes();
                for (int c = 0; c < children.getLength(); c++) {
                    String text = children.item(c).getTextContent().strip();
                    if (!text.isEmpty()) {
                        row.add(text);
                    }
                }
                rows.add(row);
            }
        }
        return rows;
    }

    public static DocumentBuilder parser() throws ParserConfigurationException {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        DocumentBuilder builder = factory.newDocumentBuilder();
        builder.setErrorHandler(null);
        return builder;
    }

    private static Document load(String name) {
        try (var in = new ClassPathResource("data/" + name + ".xml").getInputStream()) {
            return parser().parse(in);
        } catch (IOException | SAXException | ParserConfigurationException broken) {
            throw new IllegalStateException(name, broken);
        }
    }
}
