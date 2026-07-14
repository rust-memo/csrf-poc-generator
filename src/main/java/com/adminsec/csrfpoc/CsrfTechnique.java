package com.adminsec.csrfpoc;

public enum CsrfTechnique {
    AUTO("Auto"),
    HTML_FORM("HTML form"),
    PLAIN_TEXT_FORM("Plain text form"),
    XHR("Cross-origin XHR");

    private final String label;

    CsrfTechnique(String label) { this.label = label; }

    @Override public String toString() { return label; }
}
