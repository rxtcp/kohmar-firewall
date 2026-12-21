package org.kohmar.web.experiment.infrastructure.benchmark;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.TreeMap;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.font.PDType0Font;
import org.kohmar.web.experiment.application.StudyReportExports;
import org.kohmar.web.experiment.domain.Study.Rejected;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

@Component
class ComparisonDocuments implements StudyReportExports {
    private static final String TITLE = "Сравнение исследований Java и C++";
    private static final List<String> HEADINGS = List.of("Раздел", "Параметр", "Контроль", "Вариант");
    private final ObjectMapper json;

    ComparisonDocuments(ObjectMapper json) { this.json = json; }

    @Override public byte[] render(String verifiedReport, Format format) {
        if (format == Format.JSON) return verifiedReport.getBytes(StandardCharsets.UTF_8);
        var report = json.readTree(verifiedReport);
        boolean study = report.has("study_id");
        var rows = study ? studyRows(report) : rows(report);
        if (format == Format.CSV) return csv(rows);
        String title = study ? "Отчёт об исследовании Java и C++" : TITLE;
        try (var document = new PDDocument(); var bytes = new ByteArrayOutputStream();
             InputStream resource = Objects.requireNonNull(ComparisonDocuments.class.getResourceAsStream("/fonts/DejaVuSans-Report.ttf"))) {
            document.getDocumentInformation().setTitle(title);
            document.getDocumentInformation().setSubject("Условия измерения, парные оценки и первичные данные");
            try (var page = new TablePage(document, PDType0Font.load(document, resource), title)) {
                for (var row : rows) page.row(row);
            }
            document.save(bytes);
            return bytes.toByteArray();
        } catch (IOException failure) {
            throw new Rejected("integrity", "report_pdf");
        }
    }

    private static List<List<String>> studyRows(JsonNode report) {
        var rows = new ArrayList<List<String>>();
        rows.add(List.of("Серия", "Исследование", text(report.path("study_id")), ""));
        rows.add(List.of("Серия", "Прогоны", text(report.path("runs")), ""));
        rows.add(List.of("Серия", "Попытки", text(report.path("attempts")), ""));
        rows.add(List.of("Серия", "Принятые прогоны", text(report.path("accepted_runs")), ""));
        for (var attempt : report.path("selected")) {
            var data = attempt.path("report");
            rows.add(List.of("Первичные данные", "Прогон / попытка", text(attempt.path("run_id")), text(attempt.path("attempt_id"))));
            rows.add(List.of("Обмен", "Подтверждения и ошибки", text(data.path("acknowledged")), text(data.path("errors"))));
            rows.add(List.of("Обмен", "RTT p50 и p95 (нс)", text(data.path("rtt").path("p50")), text(data.path("rtt").path("p95"))));
        }
        return rows;
    }

    private static List<List<String>> rows(JsonNode report) {
        var rows = new ArrayList<List<String>>();
        rows.add(List.of("Методика", "Версия отчёта", text(report.path("schema_version")), ""));
        rows.add(List.of("Методика", "Способ сравнения", text(report.path("mode")), text(report.path("factor"))));
        rows.add(List.of("Методика", "Показатель", text(report.path("metric")), "Целые наносекунды"));
        if (report.path("metric").asText().startsWith("codec_"))
            rows.add(List.of("Методика", "Округление времени кодирования", "Ближайшая целая наносекунда", ""));
        rows.add(List.of("Методика", "Парная оценка", "Медиана разностей между повторами",
                "95%-й перцентильный bootstrap-интервал, поправка на число сравнений"));
        rows.add(List.of("Фильтр", "Размер сообщения (байт)", text(report.path("filter").path("payload_bytes")), ""));
        rows.add(List.of("Фильтр", "Интенсивность (событий/с)", text(report.path("filter").path("offered_rate")), ""));
        conditions(rows, "", report.path("control_conditions"));
        conditions(rows, "/окружение", report.path("control_execution_conditions"));
        for (var comparison : report.path("comparisons")) {
            rows.add(List.of("Серия", "Идентификаторы", text(report.path("control")), text(comparison.path("candidate"))));
            rows.add(List.of("Серия", "Результат", "", text(comparison.path("status"))));
            rows.add(List.of("Серия", "Число сопоставимых пар", "", text(comparison.path("pairs"))));
            rows.add(List.of("Исключения", "Непригодные прогоны", text(comparison.path("control_exclusions")),
                    text(comparison.path("candidate_exclusions"))));
            differences(rows, "Условия плана", comparison.path("differences"));
            differences(rows, "Условия прогона", comparison.path("execution_differences"));
            conditions(rows, "/вариант/окружение", comparison.path("candidate_execution_conditions"));
            var effect = comparison.path("effect");
            if (effect.isObject()) {
                rows.add(List.of("Эффект", "Оценка разности (нс)", "", text(effect.path("median"))));
                rows.add(List.of("Эффект", "Интервал с поправкой (нс)", text(effect.path("adjusted").path("low")),
                        text(effect.path("adjusted").path("high"))));
                rows.add(List.of("Методика", "Seed и число выборок", text(effect.path("seed")), text(effect.path("draws"))));
                if (!effect.path("sufficient").asBoolean()) rows.add(List.of("Ограничение", "Меньше 10 пар повторов", "", ""));
                var missing = new TreeMap<String, Integer>();
                for (var reason : effect.path("missing")) missing.merge(reason.asText(), 1, Integer::sum);
                missing.forEach((reason, count) -> rows.add(List.of("Пропущенные пары", reason, "", count.toString())));
            }
            for (var pair : comparison.path("paired_runs")) {
                rows.add(List.of("Первичные данные", "Прогон / попытка / отчёт",
                        reference(pair.path("control")), reference(pair.path("candidate"))));
            }
        }
        return rows;
    }

    private static void conditions(List<List<String>> rows, String path, JsonNode value) {
        if (value.isObject()) {
            for (String name : value.propertyNames()) conditions(rows, path + "/" + name, value.path(name));
        } else if (value.isArray()) {
            for (int i = 0; i < value.size(); i++) conditions(rows, path + "/" + i, value.path(i));
        } else rows.add(List.of("Контрольный план", path, text(value), ""));
    }

    private static void differences(List<List<String>> rows, String group, JsonNode changes) {
        for (var difference : changes) rows.add(List.of(group, difference.path("path").asText(),
                text(difference.path("control")), text(difference.path("candidate"))));
    }

    private static String reference(JsonNode source) {
        return source.path("run").asText() + " / " + source.path("attempt").asText() + " / " + source.path("report").asText();
    }

    private static String text(JsonNode value) {
        if (value.isNull() || value.isMissingNode()) return "—";
        return value.isTextual() ? value.asText() : value.toString();
    }

    private static byte[] csv(List<List<String>> rows) {
        var output = new StringBuilder();
        csvRow(output, HEADINGS);
        for (var row : rows) csvRow(output, row);
        return output.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static void csvRow(StringBuilder output, List<String> row) {
        for (int i = 0; i < row.size(); i++) {
            if (i > 0) output.append(',');
            String value = row.get(i);
            String leading = value.stripLeading();
            boolean numeric = value.matches("-?[0-9]+(?:\\.[0-9]+)?");
            if ((!leading.isEmpty() && "=+-@".indexOf(leading.charAt(0)) >= 0 && !numeric)
                    || (!value.isEmpty() && Character.isISOControl(value.charAt(0)))) value = "'" + value;
            output.append('"').append(value.replace("\"", "\"\"")).append('"');
        }
        output.append("\r\n");
    }

    private static final class TablePage implements AutoCloseable {
        private static final float[] WIDTH = {128, 172, 238, 238};
        private static final float LEFT = 32;
        private static final float FONT = 9;
        private static final float LINE_HEIGHT = 13;
        private static final float BOTTOM = 42;
        private final PDDocument document;
        private final PDType0Font font;
        private final String title;
        private PDPageContentStream stream;
        private float y;
        private int number;

        TablePage(PDDocument document, PDType0Font font, String title) throws IOException {
            this.document = document;
            this.font = font;
            this.title = title;
            this.stream = open();
            header();
        }

        private PDPageContentStream open() throws IOException {
            var page = new PDPage(new PDRectangle(PDRectangle.A4.getHeight(), PDRectangle.A4.getWidth()));
            document.addPage(page);
            y = page.getMediaBox().getHeight() - 34;
            number++;
            return new PDPageContentStream(document, page);
        }

        private void header() throws IOException {
            line(title, LEFT, y, 15);
            y -= 26;
            float x = LEFT;
            for (int i = 0; i < HEADINGS.size(); i++) {
                line(HEADINGS.get(i), x, y, FONT);
                x += WIDTH[i];
            }
            y -= 17;
            line("Страница " + number, LEFT, 23, FONT);
        }

        private void line(String value, float x, float height, float fontSize) throws IOException {
            stream.beginText();
            stream.setFont(font, fontSize);
            stream.newLineAtOffset(x, height);
            stream.showText(value);
            stream.endText();
        }

        private void row(List<String> cells) throws IOException {
            var lines = new ArrayList<List<String>>();
            int maximum = 0;
            for (int i = 0; i < cells.size(); i++) {
                var wrapped = wrap(cells.get(i), WIDTH[i] - 12);
                maximum = Math.max(maximum, wrapped.size());
                lines.add(wrapped);
            }
            for (int current = 0; current < maximum; current++) {
                if (y < BOTTOM) {
                    stream.close();
                    stream = open();
                    header();
                }
                float x = LEFT;
                for (int i = 0; i < lines.size(); i++) {
                    var cell = lines.get(i);
                    if (current < cell.size()) line(cell.get(current), x, y, FONT);
                    x += WIDTH[i];
                }
                y -= LINE_HEIGHT;
            }
            y -= 5;
        }

        private List<String> wrap(String value, float width) throws IOException {
            var lines = new ArrayList<String>();
            var line = new StringBuilder();
            float used = 0;
            for (int offset = 0; offset < value.length();) {
                int point = value.codePointAt(offset);
                offset += Character.charCount(point);
                String glyph = Character.isISOControl(point) ? " " : Character.toString(point);
                float size;
                try { size = font.getStringWidth(glyph) * FONT / 1000; }
                catch (IllegalArgumentException unsupported) {
                    glyph = "[U+" + Integer.toHexString(point).toUpperCase(Locale.ROOT) + "]";
                    size = font.getStringWidth(glyph) * FONT / 1000;
                }
                if (used + size > width && !line.isEmpty()) {
                    lines.add(line.toString());
                    line.setLength(0);
                    used = 0;
                }
                line.append(glyph);
                used += size;
            }
            lines.add(line.toString());
            return lines;
        }

        @Override public void close() throws IOException { stream.close(); }
    }
}
