package lab;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.autoconfigure.freemarker.FreeMarkerAutoConfiguration;

/** Template engines lab, the Java application. The bugs are real: only for the lab's Docker networks. */
@SpringBootApplication(exclude = FreeMarkerAutoConfiguration.class)
public class App {
  public static void main(String[] args) {
    if (System.getenv().getOrDefault("LAB_API_KEY", "").isEmpty()) {
      System.err.println("no planted secrets: start the lab with ./up.sh");
      System.exit(1);
    }
    SpringApplication.run(App.class, args);
  }
}
