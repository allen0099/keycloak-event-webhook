package io.github.allen0099.keycloak.webhook;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.UncheckedIOException;
import java.util.LinkedHashMap;
import java.util.Map;
import org.keycloak.events.Event;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.events.admin.AuthDetails;

/**
 * The JSON body sent for an event. Every key is always present (null when Keycloak has no value),
 * so receivers can rely on the shape; {@code version} changes only when it does.
 */
record EventPayload(String id, String json) {

    static final int VERSION = 1;

    // Not Keycloak's JsonSerialization: it leaves out null values, and the payload keeps every key.
    private static final ObjectMapper MAPPER = new ObjectMapper();

    static EventPayload of(Event event, Map<String, String> headers) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("version", VERSION);
        body.put("kind", "user");
        body.put("id", event.getId());
        body.put("time", event.getTime());
        body.put("type", event.getType() == null ? null : event.getType().name());
        body.put("realmId", event.getRealmId());
        body.put("realmName", event.getRealmName());
        body.put("clientId", event.getClientId());
        body.put("userId", event.getUserId());
        body.put("sessionId", event.getSessionId());
        body.put("ipAddress", event.getIpAddress());
        body.put("error", event.getError());
        body.put("details", event.getDetails() == null ? Map.of() : event.getDetails());
        body.put("request", Map.of("headers", headers));
        return new EventPayload(event.getId(), write(body));
    }

    static EventPayload of(AdminEvent event, String representation, Map<String, String> headers) {
        AuthDetails auth = event.getAuthDetails();
        Map<String, Object> authBody = new LinkedHashMap<>();
        authBody.put("realmId", auth == null ? null : auth.getRealmId());
        authBody.put("realmName", auth == null ? null : auth.getRealmName());
        authBody.put("clientId", auth == null ? null : auth.getClientId());
        authBody.put("userId", auth == null ? null : auth.getUserId());
        authBody.put("ipAddress", auth == null ? null : auth.getIpAddress());

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("version", VERSION);
        body.put("kind", "admin");
        body.put("id", event.getId());
        body.put("time", event.getTime());
        body.put(
                "operationType",
                event.getOperationType() == null
                        ? null
                        : event.getOperationType().name());
        body.put("resourceType", event.getResourceTypeAsString());
        body.put("resourcePath", event.getResourcePath());
        body.put("realmId", event.getRealmId());
        body.put("realmName", event.getRealmName());
        body.put("error", event.getError());
        body.put("details", event.getDetails() == null ? Map.of() : event.getDetails());
        body.put("authDetails", authBody);
        body.put("representation", representation);
        body.put("request", Map.of("headers", headers));
        return new EventPayload(event.getId(), write(body));
    }

    private static String write(Map<String, Object> body) {
        try {
            return MAPPER.writeValueAsString(body);
        } catch (JsonProcessingException e) {
            throw new UncheckedIOException(e);
        }
    }
}
