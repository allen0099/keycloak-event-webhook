package io.github.allen0099.keycloak.webhook;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Base64;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class WebhookSenderTest {

    private final List<Received> received = new CopyOnWriteArrayList<>();
    private final Deque<Integer> statuses = new ArrayDeque<>();
    private HttpServer server;
    private CountDownLatch release = new CountDownLatch(0);

    @BeforeEach
    void startReceiver() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/hook", exchange -> {
            try {
                release.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            received.add(new Received(exchange.getRequestHeaders(), body));
            int status;
            synchronized (statuses) {
                status = statuses.isEmpty() ? 204 : statuses.poll();
            }
            exchange.sendResponseHeaders(status, -1);
            exchange.close();
        });
        server.start();
    }

    @AfterEach
    void stopReceiver() {
        server.stop(0);
    }

    @Test
    void sendsASignedRequest() {
        try (WebhookSender sender = sender(Map.of())) {
            sender.submit(new EventPayload("e-1", "{\"a\":1}"));
            await(() -> sender.sent() == 1);
        }
        Received request = received.get(0);
        assertEquals("{\"a\":1}", request.body());
        assertEquals("application/json", request.headers().getFirst("Content-Type"));
        assertEquals("keycloak-event-webhook/test", request.headers().getFirst("User-Agent"));
        assertEquals("e-1", request.headers().getFirst("webhook-id"));
        String timestamp = request.headers().getFirst("webhook-timestamp");
        long now = System.currentTimeMillis() / 1000;
        assertTrue(Math.abs(now - Long.parseLong(timestamp)) < 60);
        String expected = new WebhookSigner(Base64.getDecoder().decode("MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"))
                .sign("e-1", Long.parseLong(timestamp), "{\"a\":1}");
        assertEquals(expected, request.headers().getFirst("webhook-signature"));
    }

    @Test
    void anEventWithoutIdGetsOne() {
        try (WebhookSender sender = sender(Map.of())) {
            sender.submit(new EventPayload(null, "{}"));
            await(() -> sender.sent() == 1);
        }
        assertEquals(36, received.get(0).headers().getFirst("webhook-id").length());
    }

    @Test
    void retriesServerErrorsWithTheSameId() {
        statuses.addAll(List.of(500, 429, 204));
        try (WebhookSender sender = sender(Map.of())) {
            sender.submit(new EventPayload("e-1", "{}"));
            await(() -> sender.sent() == 1);
            assertEquals(0, sender.failed());
        }
        assertEquals(3, received.size());
        assertTrue(received.stream().allMatch(r -> "e-1".equals(r.headers().getFirst("webhook-id"))));
    }

    @Test
    void doesNotRetryClientErrors() {
        statuses.add(401);
        try (WebhookSender sender = sender(Map.of())) {
            sender.submit(new EventPayload("e-1", "{}"));
            await(() -> sender.failed() == 1);
            assertEquals(0, sender.sent());
        }
        assertEquals(1, received.size());
    }

    @Test
    void givesUpAfterMaxRetries() {
        statuses.addAll(List.of(503, 503, 503));
        try (WebhookSender sender = sender(Map.of(WebhookConfig.MAX_RETRIES, "2"))) {
            sender.submit(new EventPayload("e-1", "{}"));
            await(() -> sender.failed() == 1);
        }
        assertEquals(3, received.size());
    }

    @Test
    void unreachableReceiverCountsAsFailed() {
        server.stop(0);
        try (WebhookSender sender = sender(Map.of(WebhookConfig.MAX_RETRIES, "0"))) {
            sender.submit(new EventPayload("e-1", "{}"));
            await(() -> sender.failed() == 1);
        }
    }

    @Test
    void dropsWhenTheQueueIsFull() {
        release = new CountDownLatch(1);
        try (WebhookSender sender = sender(Map.of(WebhookConfig.QUEUE_SIZE, "1"))) {
            // the first is taken by the worker (blocked at the receiver), the second waits in the queue
            sender.submit(new EventPayload("e-1", "{}"));
            await(() -> sender.queued() == 0);
            sender.submit(new EventPayload("e-2", "{}"));
            sender.submit(new EventPayload("e-3", "{}"));
            assertEquals(1, sender.dropped());
            release.countDown();
            await(() -> sender.sent() == 2);
        }
    }

    private WebhookSender sender(Map<String, String> overrides) {
        Map<String, String> options = new java.util.HashMap<>(overrides);
        options.put(WebhookConfig.URL, "http://127.0.0.1:" + server.getAddress().getPort() + "/hook");
        return new WebhookSender(WebhookConfigTest.parse(options), "keycloak-event-webhook/test", 1);
    }

    private static void await(BooleanSupplier condition) {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("condition not met within 10s");
            }
            try {
                Thread.sleep(10);
            } catch (InterruptedException e) {
                throw new AssertionError(e);
            }
        }
    }

    private record Received(Headers headers, String body) {}
}
