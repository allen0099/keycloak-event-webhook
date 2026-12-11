package io.github.allen0099.keycloak.webhook;

import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Collectors;
import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.events.Event;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventListenerProviderFactory;
import org.keycloak.events.EventType;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;
import org.keycloak.provider.ServerInfoAwareProviderFactory;

/**
 * Event listener {@code webhook}. Configured once per server through
 * {@code spi-events-listener--webhook--*} options; a realm opts in by adding {@code webhook} to its
 * event listeners. The settings and delivery counters are shown, read only, under Server info →
 * Providers.
 */
public class WebhookEventListenerProviderFactory
        implements EventListenerProviderFactory, ServerInfoAwareProviderFactory {

    public static final String PROVIDER_ID = "webhook";

    private static final Logger LOG = Logger.getLogger(WebhookEventListenerProviderFactory.class);

    private static final EventListenerProvider NOOP = new EventListenerProvider() {
        @Override
        public void onEvent(Event event) {}

        @Override
        public void onEvent(AdminEvent event, boolean includeRepresentation) {}

        @Override
        public void close() {}
    };

    private WebhookConfig config = WebhookConfig.DISABLED;
    private WebhookSender sender;

    @Override
    public EventListenerProvider create(KeycloakSession session) {
        return sender == null ? NOOP : new WebhookEventListenerProvider(session, config, sender);
    }

    @Override
    public void init(Config.Scope scope) {
        config = WebhookConfig.parse(scope::get);
        if (!config.enabled()) {
            LOG.infof("events-listener webhook: no url set, events are not sent");
            return;
        }
        String version = Objects.requireNonNullElse(getClass().getPackage().getImplementationVersion(), "dev");
        sender = new WebhookSender(config, "keycloak-event-webhook/" + version);
        LOG.infof("events-listener webhook: sending to %s", config.displayUrl());
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {}

    @Override
    public void close() {
        if (sender != null) {
            sender.close();
        }
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public List<ProviderConfigProperty> getConfigMetadata() {
        return ProviderConfigurationBuilder.create()
                .property()
                .name(WebhookConfig.URL)
                .type(ProviderConfigProperty.STRING_TYPE)
                .helpText("Receiver URL (http or https). Unset: nothing is sent.")
                .add()
                .property()
                .name(WebhookConfig.SECRET)
                .type(ProviderConfigProperty.STRING_TYPE)
                .helpText("Standard Webhooks signing secret: base64 of 24-64 random bytes, optionally prefixed"
                        + " with whsec_. Required when url is set.")
                .secret(true)
                .add()
                .property()
                .name(WebhookConfig.INCLUDE_EVENTS)
                .type(ProviderConfigProperty.STRING_TYPE)
                .helpText("Comma-separated user event types to send. Unset: all of them.")
                .add()
                .property()
                .name(WebhookConfig.INCLUDE_ADMIN_EVENTS)
                .type(ProviderConfigProperty.BOOLEAN_TYPE)
                .helpText("Also send admin events.")
                .defaultValue(false)
                .add()
                .property()
                .name(WebhookConfig.INCLUDE_REPRESENTATION)
                .type(ProviderConfigProperty.BOOLEAN_TYPE)
                .helpText("Include the representation of admin events (when the realm records it)."
                        + " It can hold personal data.")
                .defaultValue(false)
                .add()
                .property()
                .name(WebhookConfig.CAPTURE_HEADERS)
                .type(ProviderConfigProperty.STRING_TYPE)
                .helpText("Comma-separated request headers to copy into the payload.")
                .defaultValue(WebhookConfig.DEFAULT_HEADERS)
                .add()
                .property()
                .name(WebhookConfig.CONNECT_TIMEOUT_MILLIS)
                .type(ProviderConfigProperty.INTEGER_TYPE)
                .helpText("Connect timeout in milliseconds.")
                .defaultValue(WebhookConfig.DEFAULT_CONNECT_TIMEOUT_MILLIS)
                .add()
                .property()
                .name(WebhookConfig.REQUEST_TIMEOUT_MILLIS)
                .type(ProviderConfigProperty.INTEGER_TYPE)
                .helpText("Timeout of one delivery attempt in milliseconds.")
                .defaultValue(WebhookConfig.DEFAULT_REQUEST_TIMEOUT_MILLIS)
                .add()
                .property()
                .name(WebhookConfig.MAX_RETRIES)
                .type(ProviderConfigProperty.INTEGER_TYPE)
                .helpText("Retries after a failed attempt (connection error, 408, 429, 5xx), backing off 1s, 2s, 4s...")
                .defaultValue(WebhookConfig.DEFAULT_MAX_RETRIES)
                .add()
                .property()
                .name(WebhookConfig.QUEUE_SIZE)
                .type(ProviderConfigProperty.INTEGER_TYPE)
                .helpText("Events waiting for delivery; when full, new events are dropped.")
                .defaultValue(WebhookConfig.DEFAULT_QUEUE_SIZE)
                .add()
                .build();
    }

    @Override
    public Map<String, String> getOperationalInfo() {
        Map<String, String> info = new LinkedHashMap<>();
        info.put("url", config.displayUrl());
        if (!config.enabled()) {
            return info;
        }
        info.put("secret", "configured");
        info.put(
                "events",
                config.events().equals(EnumSet.allOf(EventType.class))
                        ? "all user events"
                        : config.events().stream().map(Enum::name).sorted().collect(Collectors.joining(",")));
        info.put("adminEvents", Boolean.toString(config.adminEvents()));
        info.put("representation", Boolean.toString(config.representation()));
        info.put("captureHeaders", String.join(",", config.headers()));
        info.put("sent", Long.toString(sender.sent()));
        info.put("failed", Long.toString(sender.failed()));
        info.put("dropped", Long.toString(sender.dropped()));
        info.put("queued", Integer.toString(sender.queued()));
        return info;
    }
}
