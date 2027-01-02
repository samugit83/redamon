package test.brackmoor.support;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.stereotype.Component;

/** Who is signed in: a session cookie or the token of the site. */
@Component
public class Access {

    private final String token = "Bearer " + System.getenv("SITE_TOKEN");
    private final String user = System.getenv("SITE_USER");
    private final String password = System.getenv("SITE_PASSWORD");
    private final Set<String> sessions = ConcurrentHashMap.newKeySet();

    public boolean signedIn(HttpServletRequest request) {
        return token.equals(request.getHeader("Authorization")) || sessions.contains(session(request));
    }

    public String signIn(String name, String secret) {
        if (!user.equals(name) || !password.equals(secret)) {
            return null;
        }
        String key = UUID.randomUUID().toString();
        sessions.add(key);
        return key;
    }

    public void signOut(HttpServletRequest request) {
        sessions.remove(session(request));
    }

    private static String session(HttpServletRequest request) {
        if (request.getCookies() != null) {
            for (Cookie cookie : request.getCookies()) {
                if (cookie.getName().equals("PLSESSION")) {
                    return cookie.getValue();
                }
            }
        }
        return "";
    }
}
