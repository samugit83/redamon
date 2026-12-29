import java.nio.file.*;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.xpath.*;
import org.w3c.dom.*;

/** One number per line of xpath.txt: how many nodes the JDK's own XPath engine finds. */
class XPathCheck {
    public static void main(String[] a) throws Exception {
        Document doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(Path.of(a[0], "people.xml").toFile());
        StringBuilder out = new StringBuilder();
        for (String line : Files.readAllLines(Path.of(a[0], "xpath.txt"))) {
            NodeList found = (NodeList) XPathFactory.newInstance().newXPath().evaluate(line, doc, XPathConstants.NODESET);
            out.append(found.getLength()).append('\n');
        }
        Files.writeString(Path.of(a[0], "xpath-java.txt"), out.toString());
    }
}
