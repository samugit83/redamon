package test.brackmoor.support;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/** Writes one line per request and hands the body on, so that the application can still read it. */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class HitLogFilter extends OncePerRequestFilter {

    private static final Path HITS = Path.of("/tmp/hits.jsonl");
    private static final Pattern PART_NAME = Pattern.compile("(?i)content-disposition:[^\\n]*?\\bname=\"([^\"]*)\"");
    private final ObjectMapper mapper = new ObjectMapper();

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        BufferedRequest copy = new BufferedRequest(request, request.getInputStream().readAllBytes());
        write(copy);
        chain.doFilter(copy, response);
    }

    private void write(BufferedRequest request) throws IOException {
        String body = new String(request.body, StandardCharsets.UTF_8);
        String query = request.getQueryString() == null ? "" : request.getQueryString();
        Set<String> names = new LinkedHashSet<>(request.values.keySet());
        if (request.type().startsWith("multipart/form-data")) {
            Matcher m = PART_NAME.matcher(body);
            while (m.find()) {
                names.add(m.group(1));
            }
        } else if (body.startsWith("{")) {
            try {
                JsonNode node = mapper.readTree(body);
                node.fieldNames().forEachRemaining(names::add);
            } catch (IOException notJson) {
                // The raw body is in the log anyway.
            }
        }
        Map<String, String> headers = new LinkedHashMap<>();
        for (String name : Collections.list(request.getHeaderNames())) {
            headers.put(name, String.join(", ", Collections.list(request.getHeaders(name))));
        }
        Map<String, Object> line = new LinkedHashMap<>();
        line.put("time", OffsetDateTime.now(ZoneOffset.UTC).toString());
        line.put("method", request.getMethod());
        line.put("path", request.getRequestURI());
        line.put("query", query);
        line.put("fields", names);
        line.put("body", body.length() > 65536 ? body.substring(0, 65536) : body);
        line.put("headers", headers);
        String text = mapper.writeValueAsString(line) + "\n";
        synchronized (this) {
            Files.writeString(HITS, text, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        }
    }

    private static final class BufferedRequest extends HttpServletRequestWrapper {

        private final byte[] body;
        private final Map<String, String[]> values;

        BufferedRequest(HttpServletRequest request, byte[] body) {
            super(request);
            this.body = body;
            Map<String, List<String>> found = new LinkedHashMap<>();
            read(request.getQueryString(), found);
            if (type().startsWith("application/x-www-form-urlencoded")) {
                read(new String(body, StandardCharsets.UTF_8), found);
            }
            this.values = new LinkedHashMap<>();
            found.forEach((name, list) -> values.put(name, list.toArray(String[]::new)));
        }

        private String type() {
            return getContentType() == null ? "" : getContentType().toLowerCase();
        }

        private static void read(String text, Map<String, List<String>> into) {
            if (text == null) {
                return;
            }
            for (String pair : text.split("&")) {
                if (!pair.isEmpty()) {
                    String[] halves = pair.split("=", 2);
                    into.computeIfAbsent(decode(halves[0]), k -> new ArrayList<>()).add(halves.length > 1 ? decode(halves[1]) : "");
                }
            }
        }

        private static String decode(String text) {
            try {
                return URLDecoder.decode(text, StandardCharsets.UTF_8);
            } catch (IllegalArgumentException malformed) {
                return text;
            }
        }

        @Override
        public String getParameter(String name) {
            String[] all = values.get(name);
            return all == null ? null : all[0];
        }

        @Override
        public String[] getParameterValues(String name) {
            return values.get(name);
        }

        @Override
        public Map<String, String[]> getParameterMap() {
            return Collections.unmodifiableMap(values);
        }

        @Override
        public Enumeration<String> getParameterNames() {
            return Collections.enumeration(values.keySet());
        }

        @Override
        public BufferedReader getReader() {
            return new BufferedReader(new InputStreamReader(getInputStream(), StandardCharsets.UTF_8));
        }

        @Override
        public ServletInputStream getInputStream() {
            ByteArrayInputStream source = new ByteArrayInputStream(body);
            return new ServletInputStream() {
                @Override
                public int read() {
                    return source.read();
                }

                @Override
                public boolean isFinished() {
                    return source.available() == 0;
                }

                @Override
                public boolean isReady() {
                    return true;
                }

                @Override
                public void setReadListener(ReadListener listener) {
                    throw new UnsupportedOperationException();
                }
            };
        }
    }
}
