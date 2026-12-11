package io.github.allen0099.keycloak.webhook;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.keycloak.events.EventType;

class WebhookConfigTest {

    static final String SECRET = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";

    @Test
    void withoutUrlTheListenerIsOff() {
        WebhookConfig config = WebhookConfig.parse(Map.of(WebhookConfig.SECRET, "not even checked")::get);
        assertFalse(config.enabled());
        assertEquals("(not set)", config.displayUrl());
    }

    @Test
    void defaults() {
        WebhookConfig config = parse(Map.of());
        assertTrue(config.enabled());
        assertEquals(EnumSet.allOf(EventType.class), config.events());
        assertFalse(config.adminEvents());
        assertFalse(config.representation());
        assertEquals(List.of("User-Agent"), config.headers());
        assertEquals(2000, config.connectTimeoutMillis());
        assertEquals(5000, config.requestTimeoutMillis());
        assertEquals(3, config.maxRetries());
        assertEquals(1000, config.queueSize());
        assertEquals(24, config.secret().length);
    }

    @Test
    void readsEveryOption() {
        WebhookConfig config = parse(Map.of(
                WebhookConfig.INCLUDE_EVENTS, " login_error , USER_DISABLED_BY_TEMPORARY_LOCKOUT,",
                WebhookConfig.INCLUDE_ADMIN_EVENTS, "TRUE",
                WebhookConfig.INCLUDE_REPRESENTATION, "true",
                WebhookConfig.CAPTURE_HEADERS, "User-Agent, Accept-Language",
                WebhookConfig.CONNECT_TIMEOUT_MILLIS, "100",
                WebhookConfig.REQUEST_TIMEOUT_MILLIS, "200",
                WebhookConfig.MAX_RETRIES, "0",
                WebhookConfig.QUEUE_SIZE, "5"));
        assertEquals(EnumSet.of(EventType.LOGIN_ERROR, EventType.USER_DISABLED_BY_TEMPORARY_LOCKOUT), config.events());
        assertTrue(config.adminEvents());
        assertTrue(config.representation());
        assertEquals(List.of("User-Agent", "Accept-Language"), config.headers());
        assertEquals(100, config.connectTimeoutMillis());
        assertEquals(200, config.requestTimeoutMillis());
        assertEquals(0, config.maxRetries());
        assertEquals(5, config.queueSize());
    }

    @Test
    void emptyCaptureHeadersCapturesNothing() {
        assertEquals(List.of(), parse(Map.of(WebhookConfig.CAPTURE_HEADERS, "")).headers());
    }

    @Test
    void secretWithoutPrefixIsAccepted() {
        Map<String, String> options = new HashMap<>(Map.of(WebhookConfig.URL, "https://receiver.example.com/hook"));
        options.put(WebhookConfig.SECRET, "MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw");
        assertEquals(24, WebhookConfig.parse(options::get).secret().length);
    }

    @Test
    void displayUrlHidesCredentialsAndQuery() {
        Map<String, String> options = new HashMap<>();
        options.put(WebhookConfig.URL, "https://user:pass@receiver.example.com:8443/hooks/keycloak?token=x#f");
        options.put(WebhookConfig.SECRET, SECRET);
        assertEquals(
                "https://receiver.example.com:8443/hooks/keycloak",
                WebhookConfig.parse(options::get).displayUrl());
    }

    @Test
    void rejectsInvalidValues() {
        assertInvalid(Map.of(WebhookConfig.URL, "ftp://receiver.example.com/"));
        assertInvalid(Map.of(WebhookConfig.URL, "/relative"));
        assertInvalid(Map.of(WebhookConfig.SECRET, ""));
        assertInvalid(Map.of(WebhookConfig.SECRET, "whsec_***"));
        assertInvalid(Map.of(WebhookConfig.SECRET, "whsec_c2hvcnQ="));
        assertInvalid(Map.of(WebhookConfig.INCLUDE_EVENTS, "LOGIN,NOT_AN_EVENT"));
        assertInvalid(Map.of(WebhookConfig.INCLUDE_ADMIN_EVENTS, "yes"));
        assertInvalid(Map.of(WebhookConfig.MAX_RETRIES, "-1"));
        assertInvalid(Map.of(WebhookConfig.QUEUE_SIZE, "0"));
        assertInvalid(Map.of(WebhookConfig.REQUEST_TIMEOUT_MILLIS, "5s"));
    }

    private static void assertInvalid(Map<String, String> overrides) {
        assertThrows(IllegalArgumentException.class, () -> parse(overrides), overrides.toString());
    }

    /** A valid URL and secret, with {@code overrides} on top. */
    static WebhookConfig parse(Map<String, String> overrides) {
        Map<String, String> options = new HashMap<>();
        options.put(WebhookConfig.URL, "https://receiver.example.com/hook");
        options.put(WebhookConfig.SECRET, SECRET);
        options.putAll(overrides);
        return WebhookConfig.parse(options::get);
    }
}
