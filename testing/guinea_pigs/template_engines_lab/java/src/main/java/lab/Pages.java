package lab;

import freemarker.template.Configuration;
import freemarker.template.Template;
import freemarker.template.TemplateExceptionHandler;
import jakarta.servlet.RequestDispatcher;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.StringReader;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import org.apache.velocity.VelocityContext;
import org.apache.velocity.app.VelocityEngine;
import org.springframework.boot.web.servlet.error.ErrorController;
import org.springframework.expression.EvaluationContext;
import org.springframework.expression.common.TemplateParserContext;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.SimpleEvaluationContext;
import org.springframework.expression.spel.support.StandardEvaluationContext;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.util.HtmlUtils;
import org.thymeleaf.context.WebContext;
import org.thymeleaf.spring6.SpringTemplateEngine;
import org.thymeleaf.templatemode.TemplateMode;
import org.thymeleaf.templateresolver.StringTemplateResolver;
import org.thymeleaf.web.servlet.JakartaServletWebApplication;

@Controller
public class Pages implements ErrorController {
  private final Configuration freemarker = new Configuration(Configuration.VERSION_2_3_34);
  private final VelocityEngine velocity = new VelocityEngine();
  private final SpelExpressionParser spel = new SpelExpressionParser();
  private final SpringTemplateEngine thymeleaf = new SpringTemplateEngine();

  public Pages() {
    freemarker.setLocale(Locale.US);
    freemarker.setTemplateExceptionHandler(TemplateExceptionHandler.RETHROW_HANDLER);
    freemarker.setLogTemplateExceptions(false);
    velocity.init();
    var resolver = new StringTemplateResolver();
    resolver.setTemplateMode(TemplateMode.HTML);
    thymeleaf.setTemplateResolver(resolver);
  }

  /** What a page gives back: the text, or the exception. */
  interface Render {
    String text() throws Exception;
  }

  private static ResponseEntity<String> page(String title, String body, int status) {
    return ResponseEntity.status(status).contentType(new MediaType("text", "html", StandardCharsets.UTF_8))
        .body("<!doctype html><title>" + title + "</title><p>" + body + "</p><p><a href=\"/\">Home</a></p>");
  }

  private static ResponseEntity<String> show(String title, Render render, boolean output, boolean error) {
    String text;
    try {
      text = render.text();
    } catch (Exception exception) {
      return page("Error", error ? HtmlUtils.htmlEscape(exception.toString()) : "Something went wrong.", 500);
    }
    return page(title, output ? text : "The greeting is ready.", 200);
  }

  @GetMapping("/")
  @ResponseBody
  ResponseEntity<String> home() {
    String[][] links = {{"/freemarker/greet?name=Sam", "Greeting"}, {"/freemarker/error?name=Sam", "Greeting check"},
        {"/freemarker/context/expression?name=name", "Report column"},
        {"/freemarker/context/attribute?name=name", "Report field"},
        {"/freemarker/context/key?name=name", "Report key"}, {"/velocity?name=Sam", "Card"},
        {"/spel/validate?code=A-1", "Code format"},
        {"/spel/restricted?filter=1", "Order filter"}, {"/thymeleaf/view?lang=en", "Welcome page"},
        {"/thymeleaf/header", "Welcome page, by header"}, {"/thymeleaf/text?name=Sam", "Welcome text"}};
    var items = new StringBuilder("Demo service</p><ul>");
    for (String[] link : links) {
      items.append("<li><a href=\"").append(link[0]).append("\">").append(link[1]).append("</a></li>");
    }
    return page("Demo service", items + "</ul><p>", 200);
  }

  private String freemarker(String source, Map<String, Object> model) throws Exception {
    var out = new StringWriter();
    new Template("greeting", new StringReader(source), freemarker).process(model, out);
    return out.toString();
  }

  private String greeting(String name) throws Exception {
    return freemarker("Hello " + name, Map.of("user", "Sam", "shop", "Demo"));
  }

  @GetMapping("/freemarker/greet")
  @ResponseBody
  ResponseEntity<String> freemarkerGreet(@RequestParam(defaultValue = "") String name) {
    return show("Greeting", () -> greeting(name), true, false);
  }

  @GetMapping("/freemarker/error")
  @ResponseBody
  ResponseEntity<String> freemarkerError(@RequestParam(defaultValue = "") String name) {
    return show("Greeting check", () -> greeting(name), false, true);
  }

  /** The caller's text lands inside an expression the application wrote. */
  @GetMapping("/freemarker/context/{kind}")
  @ResponseBody
  ResponseEntity<String> freemarkerContext(@PathVariable String kind, @RequestParam(defaultValue = "") String name) {
    var shapes = Map.of("expression", "${%s}", "attribute", "${user.%s}", "key", "${d['%s']}");
    if (!shapes.containsKey(kind)) {
      return page("Not found", "Not found.", 404);
    }
    Map<String, Object> model = Map.of("user", Map.of("name", "Sam"), "d", Map.of("name", "Sam"), "name", "n");
    return show("Report", () -> "Value: " + freemarker(shapes.get(kind).formatted(name), model), true, true);
  }

  @GetMapping("/velocity")
  @ResponseBody
  ResponseEntity<String> velocityCard(@RequestParam(defaultValue = "") String name) {
    return show("Card", () -> {
      var out = new StringWriter();
      velocity.evaluate(new VelocityContext(new HashMap<>(Map.of("user", "Sam"))), out, "card", "Hello " + name);
      return out.toString();
    }, true, true);
  }

  /** The message sink: a rejected value is quoted in text the application evaluates, full type access. */
  @GetMapping("/spel/validate")
  @ResponseBody
  ResponseEntity<String> spelValidate(@RequestParam(defaultValue = "") String code) {
    if (code.matches("[A-Z]-\\d{1,6}")) {
      return page("Code format", "The code is valid.", 200);
    }
    return show("Code format", () -> {
      var markers = new TemplateParserContext(code.contains("${") ? "${" : "#{", "}");
      return spel.parseExpression("Format '" + code + "' is invalid", markers)
          .getValue(new StandardEvaluationContext(), String.class);
    }, true, true);
  }

  @GetMapping("/spel/restricted")
  @ResponseBody
  ResponseEntity<String> spelRestricted(@RequestParam(defaultValue = "1") String filter) {
    EvaluationContext context = SimpleEvaluationContext.forReadOnlyDataBinding().build();
    return show("Order filter", () -> "Filter value: " + spel.parseExpression(filter).getValue(context), true, true);
  }

  /** Spring resolves the returned text as a view name, which Thymeleaf evaluates. */
  @GetMapping("/thymeleaf/view")
  String thymeleafView(@RequestParam(defaultValue = "en") String lang) {
    return "user/" + lang + "/welcome";
  }

  /** The same sink fed from a header: Thymeleaf checks the URL and the parameters, not headers. */
  @GetMapping("/thymeleaf/header")
  String thymeleafHeader(@RequestHeader(name = "X-Lang", defaultValue = "en") String lang) {
    return "user/" + lang + "/welcome";
  }

  @GetMapping("/thymeleaf/text")
  @ResponseBody
  ResponseEntity<String> thymeleafText(@RequestParam(defaultValue = "") String name,
      HttpServletRequest request, HttpServletResponse response) {
    var exchange = JakartaServletWebApplication.buildApplication(request.getServletContext())
        .buildExchange(request, response);
    return show("Welcome", () -> thymeleaf.process("Hello " + name, new WebContext(exchange)), true, true);
  }

  /** A view fails after its controller returned, so only the error page can show why. */
  @RequestMapping("/error")
  @ResponseBody
  ResponseEntity<String> error(HttpServletRequest request) {
    Object exception = request.getAttribute(RequestDispatcher.ERROR_EXCEPTION);
    if (exception == null) {
      return page("Not found", "Not found.", 404);
    }
    Throwable cause = (Throwable) exception;
    while (cause instanceof ServletException && cause.getCause() != null) {
      cause = cause.getCause();
    }
    return page("Error", HtmlUtils.htmlEscape(cause.toString()), 500);
  }
}
