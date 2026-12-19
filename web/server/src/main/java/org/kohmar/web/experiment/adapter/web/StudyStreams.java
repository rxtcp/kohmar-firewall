package org.kohmar.web.experiment.adapter.web;

import java.io.IOException;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.kohmar.web.experiment.application.StudyViews;
import org.kohmar.web.experiment.domain.JobKey;
import org.kohmar.web.experiment.domain.Study.Rejected;
import org.springframework.context.event.ContextClosedEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

@Component
class StudyStreams {
    private record Listener(JobKey key, SseEmitter channel) {}
    private final Set<Listener> listeners = ConcurrentHashMap.newKeySet();
    private final StudyViews views;

    StudyStreams(StudyViews views) { this.views = views; }

    SseEmitter open(JobKey key) {
        long initial = views.revision(key);
        var channel = new SseEmitter(180_000L);
        var listener = new Listener(key, channel);
        synchronized (listeners) {
            if (listeners.size() >= 64 || listeners.stream().filter(l -> l.key().owner().equals(key.owner())).count() >= 8)
                throw new Rejected("quota", "streams");
            listeners.add(listener);
        }
        channel.onCompletion(() -> listeners.remove(listener));
        channel.onTimeout(() -> listeners.remove(listener));
        channel.onError(error -> listeners.remove(listener));
        Thread.startVirtualThread(() -> send(listener, initial));
        return channel;
    }

    // Only the most recent revision is needed, even after a blocked write or a reconnect.
    private void send(Listener listener, long revision) {
        long sent = -1;
        int silent = 0;
        var stream = listener.channel();
        try {
            while (listeners.contains(listener)) {
                if (revision != sent) {
                    var value = Long.toString(revision);
                    stream.send(SseEmitter.event().id(value).data(value).reconnectTime(2000));
                    sent = revision;
                    silent = 0;
                } else if (++silent == 12) {
                    stream.send(SseEmitter.event().comment("alive"));
                    silent = 0;
                }
                Thread.sleep(1000);
                if (!listeners.contains(listener)) return;
                revision = views.revision(listener.key());
            }
        } catch (InterruptedException stopped) {
            Thread.currentThread().interrupt();
        } catch (IOException | RuntimeException closed) {
            // Disconnection, deletion and database outages all require a new authorized subscription.
        } finally {
            if (listeners.remove(listener)) stream.complete();
        }
    }

    @EventListener(ContextClosedEvent.class)
    void close() {
        for (var listener : listeners)
            if (listeners.remove(listener)) listener.channel().complete();
    }
}
