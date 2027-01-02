// What FreeMarker, Velocity and Thymeleaf do with the module's values.
// usage: Engines.java <values.txt> <out.json>; values.txt holds base64 lines: product, error value,
// the error value without its quote, number of "changed" values, those, then the arithmetic ones.
import java.io.StringReader;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

public class Engines {
    interface Render { String page(String source) throws Exception; }

    static String[] use(Render render, String value) {
        try {
            String text = render.page("Hello " + value);
            return new String[] {text.contains(value) ? "same" : "changed", text};
        } catch (Throwable e) {
            return new String[] {"error", e.getClass().getName() + ": " + e.getMessage()};
        }
    }

    static String json(String s) {
        var out = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') out.append('\\').append(c);
            else if (c < 0x20 || c > 0x7e) out.append(String.format("\\u%04x", (int) c));
            else out.append(c);
        }
        return out.append('"').toString();
    }

    static String list(List<String> items) { return items.stream().map(Engines::json).collect(Collectors.joining(",", "[", "]")); }

    public static void main(String[] args) throws Exception {
        List<String> values = Files.readAllLines(Path.of(args[0])).stream()
            .map(line -> new String(Base64.getDecoder().decode(line), StandardCharsets.UTF_8)).toList();
        String product = values.get(0), error = values.get(1), plain = values.get(2);
        int changed = Integer.parseInt(values.get(3));
        var ftl = new freemarker.template.Configuration(freemarker.template.Configuration.VERSION_2_3_33);
        ftl.setLogTemplateExceptions(false);
        ftl.setTemplateExceptionHandler(freemarker.template.TemplateExceptionHandler.RETHROW_HANDLER);
        var velocity = new org.apache.velocity.app.VelocityEngine();
        velocity.init();
        var thymeleaf = new org.thymeleaf.TemplateEngine();
        Map<String, Render> engines = new LinkedHashMap<>();
        engines.put("FreeMarker", s -> {
            var out = new StringWriter();
            new freemarker.template.Template("page", new StringReader(s), ftl).process(Map.of(), out);
            return out.toString();
        });
        engines.put("Velocity", s -> {
            var out = new StringWriter();
            velocity.evaluate(new org.apache.velocity.VelocityContext(), out, "page", s);
            return out.toString();
        });
        engines.put("Thymeleaf", s -> thymeleaf.process(s, new org.thymeleaf.context.Context()));
        var rows = new java.util.ArrayList<String>();
        for (var engine : engines.entrySet()) {
            Render r = engine.getValue();
            rows.add(json(engine.getKey()) + ":{\"works\":" + !use(r, "acme")[0].equals("error")
                + ",\"error\":" + list(List.of(use(r, error)))
                + ",\"plain\":" + json(use(r, plain)[0])
                + ",\"changed\":" + list(values.subList(4, 4 + changed).stream().map(v -> use(r, v)[0]).toList())
                + ",\"arithmetic\":" + list(values.subList(4 + changed, values.size()).stream()
                    .filter(v -> use(r, v)[1].contains(product)).toList()) + "}");
        }
        Files.writeString(Path.of(args[1]), "{" + String.join(",", rows) + "}");
    }
}
