package com.adminsec.csrfpoc;

import java.util.List;
import java.util.Objects;

public record PocResult(String html, CsrfTechnique technique, List<String> warnings) {
    public PocResult {
        html = Objects.requireNonNullElse(html, "");
        technique = Objects.requireNonNull(technique);
        warnings = List.copyOf(warnings == null ? List.of() : warnings);
    }
}
