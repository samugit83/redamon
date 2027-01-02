package lab;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.ContentCachingResponseWrapper;

/** One JSON line per request in /tmp/hits.jsonl, next to the process starts the trap writes there. */
@Component
public class HitLog extends OncePerRequestFilter {
  private static final Path HITS = Path.of("/tmp/hits.jsonl");
  private final ObjectMapper json = new ObjectMapper();

  @Override
  protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
      throws ServletException, IOException {
    double at = System.currentTimeMillis() / 1000.0;
    var answer = new ContentCachingResponseWrapper(response);
    try {
      chain.doFilter(request, answer);
    } finally {
      String text = new String(answer.getContentAsByteArray(), StandardCharsets.UTF_8);
      Map<String, Object> fields = new LinkedHashMap<>();
      request.getParameterMap().forEach((name, values) -> fields.put(name, values.length == 1 ? values[0] : values));
      String header = request.getHeader("X-Lang");
      if (header != null) {
        fields.put("X-Lang", header);
      }
      Map<String, Object> line = new LinkedHashMap<>();
      line.put("kind", "http");
      line.put("t", at);
      line.put("method", request.getMethod());
      line.put("path", request.getRequestURI());
      line.put("fields", fields);
      line.put("status", answer.getStatus());
      line.put("answer", text.substring(0, Math.min(200, text.length())));
      line.put("from", request.getRemoteAddr());
      line.put("agent", String.valueOf(request.getHeader("User-Agent")));
      Files.write(HITS, (json.writeValueAsString(line) + "\n").getBytes(StandardCharsets.UTF_8),
          StandardOpenOption.CREATE, StandardOpenOption.APPEND);
      answer.copyBodyToResponse();
    }
  }
}
