package org.kohmar.web.experiment.infrastructure.benchmark;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Set;
import java.util.TreeSet;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonToken;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

public final class Contract {
    private static final ObjectMapper JSON = new ObjectMapper();
    private final JsonNode schema;

    public Contract(byte[] schema) {
        this.schema = parse(schema);
    }

    static ObjectNode parse(byte[] bytes) {
        if (bytes.length > 4194304) throw new IllegalArgumentException("syntax /");
        try {
            String text = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
            try (var parser = JSON.createParser(text)) {
                var fields = new ArrayDeque<Set<String>>();
                int depth = 0;
                for (JsonToken token; (token = parser.nextToken()) != null;) {
                    switch (token) {
                        case START_OBJECT -> {
                            fields.push(new HashSet<>());
                            depth++;
                        }
                        case START_ARRAY -> depth++;
                        case END_ARRAY -> depth--;
                        case END_OBJECT -> {
                            fields.pop();
                            depth--;
                        }
                        case PROPERTY_NAME -> {
                            if (!fields.getFirst().add(parser.currentName()))
                                throw new IllegalArgumentException("duplicate " + parser.streamReadContext().pathAsPointer());
                        }
                        case VALUE_NUMBER_FLOAT -> throw new IllegalArgumentException(
                                "range " + parser.streamReadContext().pathAsPointer());
                        default -> { }
                    }
                    if (depth > 33) throw new IllegalArgumentException("syntax /");
                }
            }
            if (JSON.readTree(text) instanceof ObjectNode object) return object;
        } catch (JacksonException | CharacterCodingException invalid) {
            // Never copy the input document into a diagnostic.
            throw new IllegalArgumentException("syntax /");
        }
        throw new IllegalArgumentException("syntax /");
    }

    public ObjectNode read(String kind, byte[] bytes) {
        var document = parse(bytes);
        if (!schema.has(kind)) throw new IllegalArgumentException("syntax /");
        check(schema.path(kind), document, "");
        return document;
    }

    private static String pointer(String name) {
        return name.replace("~", "~0").replace("/", "~1");
    }

    private void check(JsonNode rule, JsonNode value, String path) {
        if (rule.isString() && schema.has(rule.asText())) rule = schema.path(rule.asText());
        if (rule.isString()) {
            scalar(rule.asText(), value, path);
        } else if (rule.isArray()) {
            int min = rule.path(0).asInt();
            int max = rule.path(1).asInt();
            if (rule.size() == 2) {
                if (!value.isIntegralNumber() || !value.canConvertToInt() || value.asInt() < min || value.asInt() > max)
                    throw new IllegalArgumentException("range " + path);
                return;
            }
            if (!value.isArray() || value.size() < min || value.size() > max)
                throw new IllegalArgumentException("length " + path);
            for (int i = 0; i < value.size(); i++) check(rule.path(2), value.path(i), path + "/" + i);
        } else {
            if (!value.isObject()) throw new IllegalArgumentException("object " + (path.isEmpty() ? "/" : path));
            for (String key : new TreeSet<>(value.propertyNames())) {
                if (key.endsWith("?") || !(rule.has(key) || rule.has(key + "?")))
                    throw new IllegalArgumentException("unknown " + path + "/" + pointer(key));
            }
            for (String field : new TreeSet<>(rule.propertyNames())) {
                boolean optional = field.endsWith("?");
                String name = optional ? field.substring(0, field.length() - 1) : field;
                if (optional && !value.has(name)) continue;
                String location = path + "/" + name;
                if (!value.has(name)) throw new IllegalArgumentException("required " + location);
                var type = rule.path(field);
                if (type.isString() && type.asText().equals("by_corpus")) {
                    scalar(schema.path("corpus").asText(), value.path("corpus"), path + "/corpus");
                    type = value.path("corpus");
                }
                check(type, value.path(name), location);
            }
            semantic((ObjectNode) value, path);
        }
    }

    private static void scalar(String type, JsonNode value, String path) {
        String text = value.isString() ? value.asText() : "";
        boolean valid = switch (type) {
            case "bool" -> value.isBoolean();
            case "id" -> text.matches("[a-zA-Z0-9_-]{1,128}");
            case "hash" -> text.matches("[0-9a-f]{64}");
            case "uuid7" -> text.matches("[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}");
            case "u64" -> text.matches("0|[1-9][0-9]{0,19}") &&
                    (text.length() < 20 || text.compareTo("18446744073709551615") <= 0);
            case "hex" -> value.isString() && text.length() <= 131072 && text.length() % 2 == 0 && text.matches("[0-9a-f]*");
            case "pad" -> value.isString() && text.length() <= 65536 && text.matches("x*");
            case "text" -> text.matches("[^\\x00-\\x1f]{1,256}") && StandardCharsets.UTF_8.newEncoder().canEncode(text);
            default -> {
                if (!Arrays.asList(type.split("\\|")).contains(text))
                    throw new IllegalArgumentException("choice " + path);
                yield true;
            }
        };
        if (!valid) throw new IllegalArgumentException(type + " " + path);
    }

    private static void semantic(ObjectNode value, String path) {
        if (value.has("adapter") && value.path("adapter").asText().startsWith("T")) {
            String adapter = value.path("adapter").asText();
            boolean nativeCall = NativeProfiles.supports(adapter);
            boolean local = nativeCall || java.util.Set.of("T06", "T07", "T12", "T13").contains(adapter);
            boolean binary = java.util.Set.of("T02", "T04", "T05", "T06", "T07", "T10", "T13", "T16", "T17", "T18", "T19", "T20", "T21", "T22").contains(adapter);
            if (!value.path("codec").asText().equals(nativeCall ? "bytes" : binary ? "protobuf" : "json"))
                throw new IllegalArgumentException("choice " + path + "/codec");
            String profile = value.path("profile").asText();
            boolean supported = adapter.equals("T10") ? profile.startsWith("mqtt-qos")
                    : adapter.equals("T14") ? profile.equals("long-poll")
                    : adapter.equals("T15") ? profile.equals("sse-rest")
                    : adapter.equals("T17") ? java.util.Set.of("unary-reuse", "unary-cold").contains(profile)
                    : adapter.equals("T20") ? profile.equals("rabbit-durable")
                    : adapter.equals("T21") ? profile.equals("kafka-ordered")
                    : adapter.equals("T22") ? java.util.Set.of("nats-core", "nats-jetstream").contains(profile)
                    : local ? profile.equals("local")
                    : profile.equals("controlled") || adapter.equals("T01") && profile.equals("poll-v1");
            if (!supported)
                throw new IllegalArgumentException("choice " + path + "/profile");
        }
        if (value.has("parameters")) Manifest.validatePlan(value, path);
        if (value.has("runs")) Manifest.validate(value, path);
        if (value.has("variants") && !value.path("level").asText().equals("codec")) {
            if (!value.path("placement").asText().equals("same_host") && value.path("variants").valueStream()
                    .anyMatch(variant -> java.util.Set.of("T06", "T07", "T10", "T12", "T13", "T18", "T19", "T20", "T21", "T22").contains(variant.path("adapter").asText())))
                throw new IllegalArgumentException("combination " + path + "/placement");
            int count = value.path("variants").size();
            var load = value.path("workload");
            String scenario = value.path("scenario").path("id").asText();
            String fault = value.path("fault_profile").asText("none");
            boolean network = scenario.equals("S08");
            boolean scale = scenario.equals("S09");
            boolean endurance = scenario.equals("S10");
            String duration = value.path("scenario").path("duration_profile").asText();
            if (endurance != !duration.isEmpty()) throw new IllegalArgumentException("combination " + path + "/scenario/duration_profile");
            if ((duration.equals("24h") || duration.equals("72h")) && (!value.path("resource_profile").asText().equals("research")
                    || value.path("timing").path("measure_s").asInt() != (duration.equals("24h") ? 86400 : 259200)))
                throw new IllegalArgumentException("combination " + path + "/timing");
            if (scale != load.has("rate_basis"))
                throw new IllegalArgumentException("combination " + path + "/workload/rate_basis");
            if (scale && load.path("devices").valueStream().anyMatch(device -> !java.util.Set.of(1, 10, 100, 1000).contains(device.asInt())))
                throw new IllegalArgumentException("choice " + path + "/workload/devices");
            if ((fault.startsWith("stop_") && !scenario.equals("S07")) || (fault.startsWith("command_") && !scenario.equals("S04"))
                    || (scenario.equals("S07") && !fault.startsWith("stop_")) || network != fault.startsWith("network_"))
                throw new IllegalArgumentException("combination " + path + "/fault_profile");
            boolean idle = scenario.equals("S01");
            if ((idle || scenario.equals("S07") || network || scale || endurance) && !value.path("placement").asText().equals("same_host"))
                throw new IllegalArgumentException("combination " + path + "/placement");
            if (network && value.path("timing").path("measure_s").asInt() < 5)
                throw new IllegalArgumentException("capacity " + path + "/timing");
            var rates = load.path("rate_per_second");
            if (idle && (rates.size() != 1 || rates.path(0).asInt() != 0))
                throw new IllegalArgumentException("combination " + path + "/workload/rate_per_second");
            if (idle && (!load.path("corpus").asText().equals("empty") || !load.path("direction").asText().equals("cpp_to_java")))
                throw new IllegalArgumentException("combination " + path + "/workload");
            if ((scenario.equals("S02") || scenario.equals("S06")) && (!load.path("corpus").asText().equals("snapshot")
                    || !load.path("direction").asText().equals("cpp_to_java")))
                throw new IllegalArgumentException("combination " + path + "/workload/corpus");
            if ((scenario.equals("S03") || scenario.equals("S07") || network || scale || endurance) && (!load.path("corpus").asText().equals("alert")
                    || !load.path("direction").asText().equals("cpp_to_java")))
                throw new IllegalArgumentException("combination " + path + "/workload/corpus");
            if ((scenario.equals("S04") || scenario.equals("S05")) && (!load.path("corpus").asText().equals("command")
                    || !load.path("direction").asText().equals("java_to_cpp")))
                throw new IllegalArgumentException("combination " + path + "/workload/corpus");
            for (var variant : value.path("variants")) {
                String adapter = variant.path("adapter").asText();
                boolean nativeCall = NativeProfiles.supports(adapter);
                if (fault.startsWith("stop_broker_") && !java.util.Set.of("T10", "T20", "T21", "T22").contains(adapter))
                    throw new IllegalArgumentException("combination " + path + "/fault_profile");
                if (network && (nativeCall || java.util.Set.of("T06", "T07", "T12", "T13").contains(adapter)))
                    throw new IllegalArgumentException("combination " + path + "/variants");
                if (value.path("placement").asText().equals("in_process") != nativeCall)
                    throw new IllegalArgumentException("combination " + path + "/placement");
                if (load.path("direction").asText().equals("java_native") != nativeCall
                        || nativeCall && !load.path("corpus").asText().equals("bytes"))
                    throw new IllegalArgumentException("choice " + path + "/workload/direction");
            }
            if (load.path("direction").asText().equals("java_to_cpp") && !load.path("corpus").asText().equals("command"))
                throw new IllegalArgumentException("choice " + path + "/workload/direction");
            for (String key : new String[]{"payload_bytes", "rate_per_second", "devices"}) {
                int length = load.path(key).size();
                if (count > 2000 / length) throw new IllegalArgumentException("capacity " + path + "/workload/" + key);
                var seen = new HashSet<Integer>();
                for (int i = 0; i < length; i++) {
                    int number = load.path(key).path(i).asInt();
                    if (!idle && key.equals("rate_per_second") && number == 0)
                        throw new IllegalArgumentException("range " + path + "/workload/rate_per_second/" + i);
                    if (scenario.equals("S03") && key.equals("rate_per_second")
                            && !java.util.Set.of(10, 100, 1000, 10000).contains(number))
                        throw new IllegalArgumentException("choice " + path + "/workload/rate_per_second/" + i);
                    if (!seen.add(number))
                        throw new IllegalArgumentException("duplicate " + path + "/workload/" + key + "/" + i);
                }
                count *= length;
            }
            if (count > 2000 / value.path("repetitions").asInt())
                throw new IllegalArgumentException("capacity " + path + "/repetitions");
            String corpus = load.path("corpus").asText();
            for (var size : load.path("payload_bytes")) {
                if (corpus.equals("empty") ? size.asInt() != 0 : !corpus.equals("bytes") && size.asInt() < 128)
                    throw new IllegalArgumentException("combination " + path + "/workload/corpus");
            }
        }
        if (value.has("content_sha256")) {
            var body = value.path("body");
            int size = switch (value.path("corpus").asText()) {
                case "empty" -> 0;
                case "bytes" -> body.path("hex").asText().length() / 2;
                default -> canonical(body).length;
            };
            if (value.path("actual_bytes").asInt() != size || value.path("payload_bytes").asInt() != size)
                throw new IllegalArgumentException("size " + path + "/actual_bytes");
        }
        for (String key : new String[]{"content_sha256", "environment_sha256"}) {
            if (value.has(key)) {
                var copy = value.deepCopy();
                copy.remove(key);
                if (!value.path(key).asText().equals(digest(copy)))
                    throw new IllegalArgumentException("checksum " + path + "/" + key);
            }
        }
        if (value.has("builds") && !digest(value.path("builds")).equals(value.path("builds_sha256").asText()))
            throw new IllegalArgumentException("checksum " + path + "/builds_sha256");
    }

    private static JsonNode sorted(JsonNode value) {
        if (value.isArray()) {
            var array = JSON.createArrayNode();
            for (var item : value) array.add(sorted(item));
            return array;
        }
        if (!value.isObject()) return value;
        var result = JSON.createObjectNode();
        for (var name : new TreeSet<>(value.propertyNames())) result.set(name, sorted(value.path(name)));
        return result;
    }

    public static byte[] canonical(JsonNode value) {
        return JSON.writeValueAsString(sorted(value)).getBytes(StandardCharsets.UTF_8);
    }

    static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException unavailable) {
            throw new IllegalStateException(unavailable);
        }
    }

    public static String digest(JsonNode value) {
        return HexFormat.of().formatHex(sha256().digest(canonical(value)));
    }

    public ObjectNode resolve(ObjectNode request, ObjectNode profile) {
        check(schema.path("request"), request, "");
        check(schema.path("profile"), profile, "");
        var parameters = Manifest.defaults(request);
        var plan = JSON.createObjectNode().put("schema_version", 1);
        plan.set("parameters", parameters);
        plan.set("settings", profile.deepCopy());
        Manifest.validatePlan(plan, "");
        return plan;
    }

    public ObjectNode create(ObjectNode request, ObjectNode profile) {
        var manifest = Manifest.manifest(request, resolve(request, profile));
        check(schema.path("manifest"), manifest, "");
        return manifest;
    }
}
