package io.github.allen0099.keycloak.webhook;

import jakarta.ws.rs.core.HttpHeaders;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.keycloak.events.Event;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.models.AbstractKeycloakTransaction;
import org.keycloak.models.KeycloakSession;

/**
 * One per Keycloak session. Builds each payload while the request is still at hand (its headers are
 * gone later), and hands them to the sender only once the session's transaction has committed: an
 * event whose transaction rolls back is never sent.
 */
final class WebhookEventListenerProvider implements EventListenerProvider {

    private final KeycloakSession session;
    private final WebhookConfig config;
    private final WebhookSender sender;
    private final List<EventPayload> pending = new ArrayList<>();

    WebhookEventListenerProvider(KeycloakSession session, WebhookConfig config, WebhookSender sender) {
        this.session = session;
        this.config = config;
        this.sender = sender;
        session.getTransactionManager().enlistAfterCompletion(new AbstractKeycloakTransaction() {
            @Override
            protected void commitImpl() {
                pending.forEach(sender::submit);
                pending.clear();
            }

            @Override
            protected void rollbackImpl() {
                pending.clear();
            }
        });
    }

    @Override
    public void onEvent(Event event) {
        if (config.events().contains(event.getType())) {
            pending.add(EventPayload.of(event, headers()));
        }
    }

    @Override
    public void onEvent(AdminEvent event, boolean includeRepresentation) {
        if (config.adminEvents()) {
            String representation = config.representation() && includeRepresentation ? event.getRepresentation() : null;
            pending.add(EventPayload.of(event, representation, headers()));
        }
    }

    @Override
    public void close() {}

    /** The configured request headers, null where absent or when the event has no HTTP request. */
    private Map<String, String> headers() {
        HttpHeaders request = null;
        try {
            request = session.getContext().getRequestHeaders();
        } catch (RuntimeException e) {
            // background jobs have no request; their events carry no headers
        }
        Map<String, String> headers = new LinkedHashMap<>();
        for (String name : config.headers()) {
            headers.put(name, request == null ? null : request.getHeaderString(name));
        }
        return headers;
    }
}
