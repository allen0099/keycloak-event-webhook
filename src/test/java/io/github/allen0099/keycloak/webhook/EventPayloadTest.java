package io.github.allen0099.keycloak.webhook;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.keycloak.events.Event;
import org.keycloak.events.EventType;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.events.admin.AuthDetails;
import org.keycloak.events.admin.OperationType;
import org.keycloak.events.admin.ResourceType;
import org.keycloak.util.JsonSerialization;

class EventPayloadTest {

    @Test
    void userEvent() throws IOException {
        Event event = new Event();
        event.setId("e-1");
        event.setTime(1700000000000L);
        event.setType(EventType.LOGIN_ERROR);
        event.setRealmId("r-1");
        event.setRealmName("my-realm");
        event.setClientId("account-console");
        event.setUserId("u-1");
        event.setIpAddress("203.0.113.7");
        event.setError("invalid_user_credentials");
        event.setDetails(Map.of("username", "alice"));
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("User-Agent", "Mozilla/5.0");
        headers.put("Accept-Language", null);

        EventPayload payload = EventPayload.of(event, headers);
        JsonNode json = JsonSerialization.readValue(payload.json(), JsonNode.class);

        assertEquals("e-1", payload.id());
        assertEquals(
                List.of(
                        "version",
                        "kind",
                        "id",
                        "time",
                        "type",
                        "realmId",
                        "realmName",
                        "clientId",
                        "userId",
                        "sessionId",
                        "ipAddress",
                        "error",
                        "details",
                        "request"),
                fieldNames(json));
        assertEquals(1, json.get("version").asInt());
        assertEquals("user", json.get("kind").asText());
        assertEquals(1700000000000L, json.get("time").asLong());
        assertEquals("LOGIN_ERROR", json.get("type").asText());
        assertEquals("my-realm", json.get("realmName").asText());
        assertTrue(json.get("sessionId").isNull(), "absent values are sent as null");
        assertEquals("alice", json.get("details").get("username").asText());
        assertEquals(
                "Mozilla/5.0",
                json.get("request").get("headers").get("User-Agent").asText());
        assertTrue(json.get("request").get("headers").get("Accept-Language").isNull());
    }

    @Test
    void userEventWithoutDetails() throws IOException {
        Event event = new Event();
        event.setId("e-2");
        event.setType(EventType.LOGIN);
        JsonNode json =
                JsonSerialization.readValue(EventPayload.of(event, Map.of()).json(), JsonNode.class);
        assertTrue(json.get("details").isObject());
        assertEquals(0, json.get("details").size());
    }

    @Test
    void adminEvent() throws IOException {
        AuthDetails auth = new AuthDetails();
        auth.setRealmId("master-id");
        auth.setRealmName("master");
        auth.setClientId("admin-cli");
        auth.setUserId("admin-1");
        auth.setIpAddress("198.51.100.1");
        AdminEvent event = new AdminEvent();
        event.setId("a-1");
        event.setTime(1700000000001L);
        event.setRealmId("r-1");
        event.setRealmName("my-realm");
        event.setOperationType(OperationType.UPDATE);
        event.setResourceType(ResourceType.USER);
        event.setResourcePath("users/u-1");
        event.setAuthDetails(auth);
        event.setRepresentation("{\"email\":\"alice@example.com\"}");

        JsonNode json = JsonSerialization.readValue(
                EventPayload.of(event, null, Map.of("User-Agent", "curl/8")).json(), JsonNode.class);

        assertEquals("admin", json.get("kind").asText());
        assertEquals("UPDATE", json.get("operationType").asText());
        assertEquals("USER", json.get("resourceType").asText());
        assertEquals("users/u-1", json.get("resourcePath").asText());
        assertEquals("admin-cli", json.get("authDetails").get("clientId").asText());
        assertEquals("198.51.100.1", json.get("authDetails").get("ipAddress").asText());
        assertTrue(json.get("representation").isNull(), "only what the listener passes in is sent");
        assertEquals(
                "curl/8", json.get("request").get("headers").get("User-Agent").asText());
    }

    @Test
    void adminEventWithRepresentation() throws IOException {
        AdminEvent event = new AdminEvent();
        event.setId("a-2");
        event.setOperationType(OperationType.CREATE);
        JsonNode json = JsonSerialization.readValue(
                EventPayload.of(event, "{\"username\":\"alice\"}", Map.of()).json(), JsonNode.class);
        assertEquals("{\"username\":\"alice\"}", json.get("representation").asText());
        assertTrue(json.get("authDetails").get("userId").isNull());
    }

    private static List<String> fieldNames(JsonNode json) {
        List<String> names = new java.util.ArrayList<>();
        json.fieldNames().forEachRemaining(names::add);
        return names;
    }
}
