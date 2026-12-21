package org.kohmar.web.experiment.application;

import org.kohmar.web.shared.domain.ValuedEnum;

public interface StudyReportExports {
    enum Format implements ValuedEnum<String> {
        JSON("json", "application/json"), CSV("csv", "text/csv;charset=UTF-8"), PDF("pdf", "application/pdf");

        private final String code;
        private final String mediaType;
        Format(String code, String mediaType) {
            this.code = code;
            this.mediaType = mediaType;
        }
        @Override public String value() { return code; }
        public String mediaType() { return mediaType; }
    }

    byte[] render(String verifiedReport, Format format);
}
