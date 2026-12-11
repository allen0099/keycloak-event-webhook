package io.github.allen0099.keycloak.webhook;

import java.net.URI;
import java.util.Arrays;
import java.util.Base64;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.Function;
import org.keycloak.events.EventType;

/**
 * The listener's server-level options ({@code spi-events-listener--webhook--<name>}).
 *
 * <p>With no {@code url} the listener is installed but sends nothing ({@link #enabled()} is false).
 * Once a URL is set every other value must be valid: a mistake stops Keycloak at startup instead of
 * losing events quietly.
 */
record WebhookConfig(
        URI url,
        byte[] secret,
        Set<EventType> events,
        boolean adminEvents,
        boolean representation,
        List<String> headers,
        int connectTimeoutMillis,
        int requestTimeoutMillis,
        int maxRetries,
        int queueSize) {

    static final String URL = "url";
    static final String SECRET = "secret";
    static final String INCLUDE_EVENTS = "include-events";
    static final String INCLUDE_ADMIN_EVENTS = "include-admin-events";
    static final String INCLUDE_REPRESENTATION = "include-representation";
    static final String CAPTURE_HEADERS = "capture-headers";
    static final String CONNECT_TIMEOUT_MILLIS = "connect-timeout-millis";
    static final String REQUEST_TIMEOUT_MILLIS = "request-timeout-millis";
    static final String MAX_RETRIES = "max-retries";
    static final String QUEUE_SIZE = "queue-size";

    static final String DEFAULT_HEADERS = "User-Agent";
    static final int DEFAULT_CONNECT_TIMEOUT_MILLIS = 2000;
    static final int DEFAULT_REQUEST_TIMEOUT_MILLIS = 5000;
    static final int DEFAULT_MAX_RETRIES = 3;
    static final int DEFAULT_QUEUE_SIZE = 1000;

    static final WebhookConfig DISABLED = new WebhookConfig(
            null,
            new byte[0],
            Set.of(),
            false,
            false,
            List.of(),
            DEFAULT_CONNECT_TIMEOUT_MILLIS,
            DEFAULT_REQUEST_TIMEOUT_MILLIS,
            DEFAULT_MAX_RETRIES,
            DEFAULT_QUEUE_SIZE);

    private static final String SECRET_PREFIX = "whsec_";
    private static final int MIN_SECRET_BYTES = 24;
    private static final int MAX_SECRET_BYTES = 64;

    /** Reads the options through {@code get} (Keycloak's {@code Config.Scope::get}). */
    static WebhookConfig parse(Function<String, String> get) {
        String url = blankToNull(get.apply(URL));
        if (url == null) {
            return DISABLED;
        }
        return new WebhookConfig(
                parseUrl(url),
                parseSecret(get.apply(SECRET)),
                parseEvents(get.apply(INCLUDE_EVENTS)),
                parseBoolean(INCLUDE_ADMIN_EVENTS, get.apply(INCLUDE_ADMIN_EVENTS)),
                parseBoolean(INCLUDE_REPRESENTATION, get.apply(INCLUDE_REPRESENTATION)),
                list(get.apply(CAPTURE_HEADERS) == null ? DEFAULT_HEADERS : get.apply(CAPTURE_HEADERS)),
                parseInt(CONNECT_TIMEOUT_MILLIS, get.apply(CONNECT_TIMEOUT_MILLIS), DEFAULT_CONNECT_TIMEOUT_MILLIS, 1),
                parseInt(REQUEST_TIMEOUT_MILLIS, get.apply(REQUEST_TIMEOUT_MILLIS), DEFAULT_REQUEST_TIMEOUT_MILLIS, 1),
                parseInt(MAX_RETRIES, get.apply(MAX_RETRIES), DEFAULT_MAX_RETRIES, 0),
                parseInt(QUEUE_SIZE, get.apply(QUEUE_SIZE), DEFAULT_QUEUE_SIZE, 1));
    }

    boolean enabled() {
        return url != null;
    }

    /** The URL without user info, query or fragment, safe to show and log. */
    String displayUrl() {
        if (url == null) {
            return "(not set)";
        }
        String port = url.getPort() == -1 ? "" : ":" + url.getPort();
        return url.getScheme() + "://" + url.getHost() + port + (url.getRawPath() == null ? "" : url.getRawPath());
    }

    private static URI parseUrl(String value) {
        URI uri;
        try {
            uri = URI.create(value);
        } catch (IllegalArgumentException e) {
            throw invalid(URL, "is not a valid URI");
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        if (!(scheme.equals("http") || scheme.equals("https")) || uri.getHost() == null) {
            throw invalid(URL, "must be an absolute http or https URL");
        }
        return uri;
    }

    /** A Standard Webhooks secret: base64, optionally prefixed with {@code whsec_}. */
    private static byte[] parseSecret(String value) {
        String secret = blankToNull(value);
        if (secret == null) {
            throw invalid(SECRET, "is required when " + URL + " is set");
        }
        if (secret.startsWith(SECRET_PREFIX)) {
            secret = secret.substring(SECRET_PREFIX.length());
        }
        byte[] key;
        try {
            key = Base64.getDecoder().decode(secret);
        } catch (IllegalArgumentException e) {
            throw invalid(SECRET, "is not base64 (after the optional " + SECRET_PREFIX + " prefix)");
        }
        if (key.length < MIN_SECRET_BYTES || key.length > MAX_SECRET_BYTES) {
            throw invalid(SECRET, "must decode to " + MIN_SECRET_BYTES + "–" + MAX_SECRET_BYTES + " bytes");
        }
        return key;
    }

    /** Unset: every user event type. */
    private static Set<EventType> parseEvents(String value) {
        if (blankToNull(value) == null) {
            return EnumSet.allOf(EventType.class);
        }
        Set<EventType> events = EnumSet.noneOf(EventType.class);
        for (String name : list(value)) {
            try {
                events.add(EventType.valueOf(name.toUpperCase(Locale.ROOT)));
            } catch (IllegalArgumentException e) {
                throw invalid(INCLUDE_EVENTS, "has an unknown event type: " + name);
            }
        }
        return events;
    }

    private static boolean parseBoolean(String name, String value) {
        String v = blankToNull(value);
        if (v == null || v.equalsIgnoreCase("false")) {
            return false;
        }
        if (v.equalsIgnoreCase("true")) {
            return true;
        }
        throw invalid(name, "must be true or false");
    }

    private static int parseInt(String name, String value, int fallback, int min) {
        String v = blankToNull(value);
        if (v == null) {
            return fallback;
        }
        try {
            int parsed = Integer.parseInt(v);
            if (parsed >= min) {
                return parsed;
            }
        } catch (NumberFormatException ignored) {
            // reported below
        }
        throw invalid(name, "must be an integer of at least " + min);
    }

    private static List<String> list(String value) {
        return Arrays.stream(value.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .toList();
    }

    private static String blankToNull(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    private static IllegalArgumentException invalid(String name, String problem) {
        return new IllegalArgumentException("events-listener webhook: option " + name + " " + problem);
    }
}
