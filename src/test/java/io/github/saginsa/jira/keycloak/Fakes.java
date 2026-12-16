package io.github.saginsa.jira.keycloak;

import com.atlassian.jira.component.ComponentAccessor;
import com.atlassian.jira.config.properties.APKeys;
import com.atlassian.jira.config.properties.ApplicationProperties;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;
import java.lang.reflect.Proxy;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

/** Just enough of Jira and of the servlet container for unit tests; any other call fails the test. */
final class Fakes {

    static final String BASE = "https://jira.example.com/jira";

    private Fakes() {
    }

    interface Call {
        Object on(String method, Object[] args) throws Throwable;
    }

    static <T> T fake(Class<T> type, Call call) {
        return type.cast(Proxy.newProxyInstance(Fakes.class.getClassLoader(), new Class<?>[] {type}, (p, m, args) -> {
            switch (m.getName()) {
                case "hashCode":
                    return System.identityHashCode(p);
                case "equals":
                    return p == args[0];
                case "toString":
                    return "fake " + type.getSimpleName();
                default:
                    return call.on(m.getName(), args);
            }
        }));
    }

    private static UnsupportedOperationException unexpected(String method) {
        return new UnsupportedOperationException(method);
    }

    /** Makes {@link Paths#baseUrl()} answer {@code url}. */
    static void jira(String url) {
        ApplicationProperties props = fake(ApplicationProperties.class, (m, a) -> {
            if ("getString".equals(m) && APKeys.JIRA_BASEURL.equals(a[0])) {
                return url;
            }
            throw unexpected(m);
        });
        ComponentAccessor.initialiseWorker(fake(ComponentAccessor.Worker.class, (m, a) -> {
            if (a != null && a.length > 0 && a[0] == ApplicationProperties.class) {
                return props;
            }
            throw unexpected(m);
        }));
    }

    static HttpServletRequest request(String contextPath, String uri, String... headers) {
        return fake(HttpServletRequest.class, (m, a) -> {
            switch (m) {
                case "getContextPath":
                    return contextPath;
                case "getRequestURI":
                    return uri;
                case "getHeaders":
                    for (int i = 0; i < headers.length; i += 2) {
                        if (headers[i].equalsIgnoreCase((String) a[0])) {
                            return Collections.enumeration(Arrays.asList(headers[i + 1]));
                        }
                    }
                    return Collections.emptyEnumeration();
                default:
                    throw unexpected(m);
            }
        });
    }

    /** One session of the container; {@link #wrapper()} is what Jira hands to a plugin, a new object each time. */
    static final class Session {
        final String id;
        final Map<String, Object> attributes = new HashMap<>();
        boolean ended;

        Session(String id) {
            this.id = id;
        }

        HttpSession wrapper() {
            return fake(HttpSession.class, (m, a) -> {
                if ("getId".equals(m)) {
                    return id;
                }
                if (ended) {
                    throw new IllegalStateException("session has ended");
                }
                switch (m) {
                    case "getCreationTime":
                        return 1L;
                    case "invalidate":
                        ended = true;
                        return null;
                    case "getAttribute":
                        return attributes.get((String) a[0]);
                    case "setAttribute":
                        attributes.put((String) a[0], a[1]);
                        return null;
                    default:
                        throw unexpected(m);
                }
            });
        }
    }
}
