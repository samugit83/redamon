package test.brackmoor.support;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.File;
import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.stereotype.Component;

/** How often each account action was called, kept in /tmp/calls.json. */
@Component
public class Calls {

    private final Map<String, Integer> counts = new LinkedHashMap<>();
    private final ObjectMapper mapper = new ObjectMapper();

    public Calls() throws IOException {
        for (String name : new String[] {"login", "logout", "delete", "payment", "password_reset"}) {
            counts.put(name, 0);
        }
        save();
    }

    public synchronized void add(String name) throws IOException {
        counts.merge(name, 1, Integer::sum);
        save();
    }

    private void save() throws IOException {
        mapper.writeValue(new File("/tmp/calls.json"), counts);
    }
}
