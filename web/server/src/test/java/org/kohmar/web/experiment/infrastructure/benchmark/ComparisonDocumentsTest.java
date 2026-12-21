package org.kohmar.web.experiment.infrastructure.benchmark;

import java.nio.charset.StandardCharsets;
import java.util.List;
import org.apache.pdfbox.Loader;
import org.apache.pdfbox.text.PDFTextStripper;
import org.junit.jupiter.api.Test;
import org.kohmar.web.experiment.application.StudyReportExports.Format;
import org.kohmar.web.experiment.domain.measurement.PairedEffect;
import tools.jackson.databind.ObjectMapper;

import static org.assertj.core.api.Assertions.assertThat;

class ComparisonDocumentsTest {
    @Test
    void reportsPreserveOutliersMissingPairsAndCyrillicWithoutCsvFormulas() throws Exception {
        var json = new ObjectMapper();
        var reports = new ComparisonDocuments(json);
        var effect = PairedEffect.compare(List.of(new PairedEffect.Pair(10L, 11L, null),
                new PairedEffect.Pair(10L, 9L, null), new PairedEffect.Pair(10L, 10010L, null),
                new PairedEffect.Pair(10L, 10L, null), new PairedEffect.Pair(10L, null, "timeout")), 1701, 10000, 1);
        assertThat(effect.differences()).containsExactly(1L, -1L, 10000L, 0L);
        assertThat(effect.interval()).isEqualTo(new PairedEffect.Interval(-1, 10000));
        var report = json.createObjectNode().put("schema_version", 1).put("control", "control").put("metric", "rtt_p50_ns");
        var comparison = report.putArray("comparisons").addObject().put("candidate", "candidate").put("pairs", 4);
        comparison.putArray("differences").addObject().put("path", "/параметр").put("control", " =1+1").put("candidate", "Ожидание");
        comparison.set("effect", json.valueToTree(effect));
        var data = report.toString();
        assertThat(json.readTree(reports.render(data, Format.JSON)).path("comparisons").path(0).path("effect").path("median").asLong()).isZero();
        var csv = new String(reports.render(data, Format.CSV), StandardCharsets.UTF_8);
        assertThat(csv).contains("\"' =1+1\"", "\"-1\",\"10000\"", "timeout", "Меньше 10 пар повторов");
        try (var pdf = Loader.loadPDF(reports.render(data, Format.PDF))) {
            var text = new PDFTextStripper().getText(pdf);
            assertThat(text).contains("Сравнение исследований Java и C++", "Ожидание", "10000", "timeout");
        }
    }
}
