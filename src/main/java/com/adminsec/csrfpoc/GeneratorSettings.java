package com.adminsec.csrfpoc;

import burp.api.montoya.persistence.Preferences;

final class GeneratorSettings {
    private static final String PREFIX = "csrfPocGenerator.";
    private CsrfTechnique technique;
    private boolean autoSubmit;
    private boolean stripCsrfParameters;

    private GeneratorSettings(CsrfTechnique technique, boolean autoSubmit, boolean stripCsrfParameters) {
        this.technique = technique;
        this.autoSubmit = autoSubmit;
        this.stripCsrfParameters = stripCsrfParameters;
    }

    static GeneratorSettings load(Preferences preferences) {
        CsrfTechnique technique = CsrfTechnique.AUTO;
        try {
            String stored = preferences.getString(PREFIX + "technique");
            if (stored != null) technique = CsrfTechnique.valueOf(stored);
        } catch (RuntimeException ignored) { }
        Boolean auto = safeBoolean(preferences, "autoSubmit");
        Boolean strip = safeBoolean(preferences, "stripCsrfParameters");
        return new GeneratorSettings(technique, auto == null || auto, strip != null && strip);
    }

    void update(PocOptions options) {
        technique = options.technique();
        autoSubmit = options.autoSubmit();
        stripCsrfParameters = options.stripCsrfParameters();
    }

    void save(Preferences preferences) {
        try {
            preferences.setString(PREFIX + "technique", technique.name());
            preferences.setBoolean(PREFIX + "autoSubmit", autoSubmit);
            preferences.setBoolean(PREFIX + "stripCsrfParameters", stripCsrfParameters);
        } catch (RuntimeException ignored) { }
    }

    PocOptions options() { return new PocOptions(technique, autoSubmit, stripCsrfParameters); }

    private static Boolean safeBoolean(Preferences preferences, String key) {
        try { return preferences.getBoolean(PREFIX + key); }
        catch (RuntimeException ignored) { return null; }
    }
}
