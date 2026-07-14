package com.adminsec.csrfpoc;

import java.util.Objects;

public record PocOptions(CsrfTechnique technique, boolean autoSubmit, boolean stripCsrfParameters) {
    public PocOptions {
        technique = Objects.requireNonNullElse(technique, CsrfTechnique.AUTO);
    }

    public static PocOptions defaults() { return new PocOptions(CsrfTechnique.AUTO, true, false); }
}
