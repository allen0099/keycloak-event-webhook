package io.github.allen0099.keycloak.webhook;

import java.io.IOException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import org.jboss.logging.Logger;

/**
 * Delivers payloads from one background thread, so a slow or unreachable receiver never holds up
 * the request that raised the event. Nothing is persisted: what is still queued when Keycloak stops,
 * or what fails every retry, is logged (event id and type of failure only) and dropped.
 */
final class WebhookSender implements AutoCloseable {

    private static final Logger LOG = Logger.getLogger(WebhookSender.class);
    private static final long FIRST_BACKOFF_MILLIS = 1000;

    private final WebhookConfig config;
    private final WebhookSigner signer;
    private final HttpClient client;
    private final String userAgent;
    private final long firstBackoffMillis;
    private final ThreadPoolExecutor executor;
    private final AtomicLong sent = new AtomicLong();
    private final AtomicLong failed = new AtomicLong();
    private final AtomicLong dropped = new AtomicLong();

    WebhookSender(WebhookConfig config, String userAgent) {
        this(config, userAgent, FIRST_BACKOFF_MILLIS);
    }

    WebhookSender(WebhookConfig config, String userAgent, long firstBackoffMillis) {
        this.config = config;
        this.signer = new WebhookSigner(config.secret());
        this.client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofMillis(config.connectTimeoutMillis()))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
        this.userAgent = userAgent;
        this.firstBackoffMillis = firstBackoffMillis;
        // ponytail: one thread delivers in order and retries block the queue; a dead receiver fills
        // the queue and later events are dropped. Add workers if one receiver cannot keep up.
        this.executor = new ThreadPoolExecutor(
                1, 1, 0, TimeUnit.MILLISECONDS, new ArrayBlockingQueue<>(config.queueSize()), runnable -> {
                    Thread thread = new Thread(runnable, "keycloak-event-webhook");
                    thread.setDaemon(true);
                    return thread;
                });
    }

    /** Queues the payload; never blocks and never throws. */
    void submit(EventPayload payload) {
        try {
            executor.execute(() -> deliver(payload));
        } catch (RejectedExecutionException e) {
            dropped.incrementAndGet();
            LOG.warnf("webhook queue full or closed, event %s dropped", payload.id());
        }
    }

    long sent() {
        return sent.get();
    }

    long failed() {
        return failed.get();
    }

    long dropped() {
        return dropped.get();
    }

    int queued() {
        return executor.getQueue().size();
    }

    /** Stops taking events and waits briefly for the queue to drain. */
    @Override
    public void close() {
        executor.shutdown();
        try {
            if (!executor.awaitTermination(config.requestTimeoutMillis(), TimeUnit.MILLISECONDS)) {
                int left = executor.shutdownNow().size();
                dropped.addAndGet(left);
                LOG.warnf("webhook stopped with %d undelivered events", left);
            }
        } catch (InterruptedException e) {
            executor.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }

    private void deliver(EventPayload payload) {
        String id = payload.id() != null ? payload.id() : UUID.randomUUID().toString();
        String outcome = "";
        for (int attempt = 0; attempt <= config.maxRetries(); attempt++) {
            if (attempt > 0 && !sleep(firstBackoffMillis << (attempt - 1))) {
                break;
            }
            long timestamp = System.currentTimeMillis() / 1000;
            HttpRequest request = HttpRequest.newBuilder(config.url())
                    .timeout(Duration.ofMillis(config.requestTimeoutMillis()))
                    .header("Content-Type", "application/json")
                    .header("User-Agent", userAgent)
                    .header("webhook-id", id)
                    .header("webhook-timestamp", Long.toString(timestamp))
                    .header("webhook-signature", signer.sign(id, timestamp, payload.json()))
                    .POST(HttpRequest.BodyPublishers.ofString(payload.json()))
                    .build();
            try {
                int status = client.send(request, HttpResponse.BodyHandlers.discarding())
                        .statusCode();
                if (status >= 200 && status < 300) {
                    sent.incrementAndGet();
                    return;
                }
                outcome = "HTTP " + status;
                if (!retryable(status)) {
                    break;
                }
            } catch (IOException e) {
                outcome = e.getClass().getSimpleName();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                outcome = "interrupted";
                break;
            }
        }
        failed.incrementAndGet();
        // The payload may hold personal data (e-mail addresses in details): never log it.
        LOG.errorf("webhook delivery of event %s failed: %s", id, outcome);
    }

    private static boolean retryable(int status) {
        return status == 408 || status == 429 || status >= 500;
    }

    private static boolean sleep(long millis) {
        try {
            Thread.sleep(millis);
            return true;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }
}
