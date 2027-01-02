// Injection point lab, the `java` application: FreeMarker, Velocity and Thymeleaf.
// Every buggy page (B..) has a safe twin (S..). The bugs are real: lab networks only.
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.StringReader;
import java.io.StringWriter;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.stream.Collectors;

public class Server {
    static final Path HITS = Path.of("/tmp/hits.jsonl");
    static final freemarker.template.Configuration FREEMARKER =
        new freemarker.template.Configuration(freemarker.template.Configuration.VERSION_2_3_33);
    static final org.apache.velocity.app.VelocityEngine VELOCITY = new org.apache.velocity.app.VelocityEngine();
    static final org.thymeleaf.TemplateEngine THYMELEAF = new org.thymeleaf.TemplateEngine();

    record Reply(int status, String title, String body) {}
    interface Page { Reply show(String value) throws Exception; }
    record Route(String field, Page page) {}

    static String freemarker(String source, Map<String, Object> values) throws Exception {
        var out = new StringWriter();
        new freemarker.template.Template("page", new StringReader(source), FREEMARKER).process(values, out);
        return out.toString();
    }

    static String velocity(String source, Map<String, Object> values) {
        var out = new StringWriter();
        VELOCITY.evaluate(new org.apache.velocity.VelocityContext(new java.util.HashMap<>(values)), out, "page", source);
        return out.toString();
    }

    static String thymeleaf(String source, Map<String, Object> values) {
        return THYMELEAF.process(source, new org.thymeleaf.context.Context(java.util.Locale.ENGLISH, values));
    }

    static final Map<String, Route> ROUTES = new LinkedHashMap<>();
    static {
        // B19: FreeMarker, its error hidden. S19: the value as a variable.
        ROUTES.put("/java/hello", new Route("name", v -> new Reply(200, "Hello", freemarker("<p>Hello " + v + "!</p>", Map.of()))));
        ROUTES.put("/java/welcome", new Route("name", v -> new Reply(200, "Welcome", freemarker("<p>Welcome ${name?html}!</p>", Map.of("name", v)))));
        ROUTES.put("/java/banner", new Route("label", v -> new Reply(200, "Banner", velocity("<p>Now: " + v + "</p>", Map.of()))));
        ROUTES.put("/java/ribbon", new Route("label", v -> new Reply(200, "Ribbon", velocity("<p>Now: $label</p>", Map.of("label", escape(v))))));
        ROUTES.put("/java/card", new Route("title", v -> new Reply(200, "Card", thymeleaf("<p>Card: " + v + "</p>", Map.of()))));
        ROUTES.put("/java/badge", new Route("title", v -> new Reply(200, "Badge", thymeleaf("<p>Badge: [[${title}]]</p>", Map.of("title", v)))));
    }

    static Reply home() {
        String links = ROUTES.entrySet().stream()
            .map(r -> "<li><a href=\"" + r.getKey() + "?" + r.getValue().field() + "=Anna\">" + r.getKey() + "</a></li>")
            .collect(Collectors.joining());
        return new Reply(200, "Java office", "<ul>" + links + "</ul>");
    }

    static String escape(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;").replace("'", "&#39;");
    }

    /** The name=value pairs of a query or a form, in the order they were sent. */
    static List<String[]> pairs(String encoded) {
        var out = new ArrayList<String[]>();
        for (String pair : (encoded == null ? "" : encoded).split("&")) {
            if (pair.isEmpty()) continue;
            String[] parts = pair.split("=", 2);
            out.add(new String[] {decode(parts[0]), parts.length > 1 ? decode(parts[1]) : ""});
        }
        return out;
    }

    static String decode(String s) {
        try { return URLDecoder.decode(s, StandardCharsets.UTF_8); } catch (IllegalArgumentException e) { return s; }
    }

    static void handle(HttpExchange exchange) throws IOException {
        double at = System.currentTimeMillis() / 1000.0;
        String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.ISO_8859_1);
        String path = exchange.getRequestURI().getPath(), query = exchange.getRequestURI().getRawQuery();
        List<String[]> sent = pairs(query);
        Reply reply;
        Route route = ROUTES.get(path);
        try {
            if (path.equals("/")) reply = home();
            else if (route == null) reply = new Reply(404, "Not found", "<p>There is no such page.</p>");
            else if (!exchange.getRequestMethod().equals("GET")) reply = new Reply(405, "Not allowed", "<p>Read only.</p>");
            else reply = route.page().show(sent.stream().filter(p -> p[0].equals(route.field())).map(p -> p[1]).findFirst().orElse(""));
        } catch (Throwable e) {
            reply = new Reply(500, "Something went wrong", "<p>Please try again later.</p>");
        }
        byte[] page = ("<!doctype html><html><head><title>" + reply.title() + "</title></head><body><h1>" + reply.title() + "</h1>"
            + reply.body() + "<p><a href=\"/\">Home</a></p></body></html>").getBytes(StandardCharsets.UTF_8);
        log(exchange, at, path, query == null ? "" : query, sent, body, reply.status());
        exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
        exchange.sendResponseHeaders(reply.status(), page.length);
        try (var out = exchange.getResponseBody()) { out.write(page); }
    }

    /** The lab's truth about what was sent: one JSON line per request, no HTTP surface for it. */
    static synchronized void log(HttpExchange exchange, double at, String path, String query, List<String[]> sent, String body, int status) throws IOException {
        String names = sent.stream().map(p -> json(p[0])).collect(Collectors.joining(","));
        String headers = exchange.getRequestHeaders().entrySet().stream()
            .map(h -> json(title(h.getKey())) + ":" + json(String.join(", ", h.getValue()))).collect(Collectors.joining(","));
        Files.writeString(HITS, "{\"t\":" + String.format(java.util.Locale.ROOT, "%.3f", at) + ",\"method\":" + json(exchange.getRequestMethod())
            + ",\"path\":" + json(path) + ",\"query\":" + json(query) + ",\"fields\":[" + names + "],\"body\":" + json(body.substring(0, Math.min(body.length(), 8192)))
            + ",\"status\":" + status + ",\"from\":" + json(exchange.getRemoteAddress().getAddress().getHostAddress()) + ",\"headers\":{" + headers + "}}\n",
            StandardOpenOption.CREATE, StandardOpenOption.APPEND);
    }

    /** `User-agent` is what the JDK makes of a header's name; the other services log `User-Agent`. */
    static String title(String header) {
        return java.util.Arrays.stream(header.split("-")).map(w -> w.isEmpty() ? w : Character.toUpperCase(w.charAt(0)) + w.substring(1))
            .collect(Collectors.joining("-"));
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

    public static void main(String[] args) throws IOException {
        FREEMARKER.setLogTemplateExceptions(false);
        FREEMARKER.setTemplateExceptionHandler(freemarker.template.TemplateExceptionHandler.RETHROW_HANDLER);
        VELOCITY.init();
        HttpServer server = HttpServer.create(new InetSocketAddress(80), 50);
        server.createContext("/", Server::handle);
        server.setExecutor(Executors.newFixedThreadPool(16));
        server.start();
        System.out.println("java lab ready");
    }
}
