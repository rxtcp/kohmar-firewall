package org.kohmar.web.device.adapter.web;

import java.io.IOException;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import org.springframework.context.event.ContextClosedEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

@Component
final class DeviceUpdates {
    private final Set<Subscription> subscriptions = ConcurrentHashMap.newKeySet();

    private record Subscription(String device, SseEmitter stream, ArrayBlockingQueue<Boolean> changes) {}

    SseEmitter open(String device) {
        var stream = new SseEmitter(300_000L);
        var subscription = new Subscription(device, stream, new ArrayBlockingQueue<>(1));
        subscriptions.add(subscription);
        stream.onCompletion(() -> subscriptions.remove(subscription));
        stream.onTimeout(() -> {
            subscriptions.remove(subscription);
            stream.complete();
        });
        stream.onError(error -> subscriptions.remove(subscription));
        Thread.startVirtualThread(() -> send(subscription));
        return stream;
    }

    @EventListener(ContextClosedEvent.class)
    void closeStreams() {
        for (var subscription : subscriptions) {
            subscriptions.remove(subscription);
            subscription.changes().offer(false);
            subscription.stream().complete();
        }
    }

    void changed(String device) {
        // Slow browsers need only the latest snapshot. Never block the device's HTTPS reply.
        for (var subscription : subscriptions) {
            if (subscription.device().equals(device)) subscription.changes().offer(true);
        }
    }

    private void send(Subscription subscription) {
        try {
            subscription.stream().send(SseEmitter.event().data("ready").reconnectTime(1500));
            while (subscriptions.contains(subscription)) {
                var update = subscription.changes().poll(12, TimeUnit.SECONDS);
                if (!subscriptions.contains(subscription)) return;
                subscription.stream().send(update == null ? SseEmitter.event().comment("alive")
                        : SseEmitter.event().data("changed"));
            }
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
            subscription.stream().complete();
        } catch (IOException | IllegalStateException disconnected) {
            // The servlet container finishes a disconnected response.
        } finally {
            subscriptions.remove(subscription);
        }
    }
}
