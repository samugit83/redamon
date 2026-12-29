package test.brackmoor.support;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;

/** The ledger database. It is filled at the start; the pages read it as the user clerk. */
@Component
public class Ledger {

    private static final String URL = "jdbc:h2:mem:ledger";

    public Ledger() throws SQLException, IOException {
        try (Connection owner = DriverManager.getConnection(URL + ";DB_CLOSE_DELAY=-1", "keeper", "keeper-local"); Statement statement = owner.createStatement()) {
            statement.execute(new ClassPathResource("data/ledger.sql").getContentAsString(StandardCharsets.UTF_8));
        }
    }

    private static Connection open() throws SQLException {
        return DriverManager.getConnection(URL, "clerk", "clerk-local");
    }

    public List<List<String>> read(String query) throws SQLException {
        try (Connection link = open(); Statement statement = link.createStatement()) {
            statement.setQueryTimeout(8);
            try (ResultSet found = statement.executeQuery(query)) {
                return rows(found);
            }
        }
    }

    public List<List<String>> read(String query, String value) throws SQLException {
        try (Connection link = open(); PreparedStatement statement = link.prepareStatement(query)) {
            statement.setString(1, value);
            try (ResultSet found = statement.executeQuery()) {
                return rows(found);
            }
        }
    }

    private static List<List<String>> rows(ResultSet found) throws SQLException {
        List<List<String>> rows = new ArrayList<>();
        int width = found.getMetaData().getColumnCount();
        while (found.next() && rows.size() < 200) {
            List<String> row = new ArrayList<>();
            for (int i = 1; i <= width; i++) {
                String cell = found.getString(i);
                row.add(cell == null ? "" : cell);
            }
            rows.add(row);
        }
        return rows;
    }
}
