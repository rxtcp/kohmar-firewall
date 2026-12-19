package org.kohmar.web.shared.domain;

import java.util.Arrays;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;
import java.util.stream.Collectors;

public interface ValuedEnum<V> {
    V value();

    static <V, E extends Enum<E> & ValuedEnum<V>> Optional<E> fromValue(Class<E> type, V code) {
        var index = Index.CODES.computeIfAbsent(type, ignored -> Arrays.stream(type.getEnumConstants())
                .collect(Collectors.toUnmodifiableMap(ValuedEnum::value, Function.identity())));
        return Optional.ofNullable(index.get(code)).map(type::cast);
    }

    final class Index {
        private static final Map<Class<?>, Map<?, ?>> CODES = new ConcurrentHashMap<>();
        private Index() {}
    }
}
