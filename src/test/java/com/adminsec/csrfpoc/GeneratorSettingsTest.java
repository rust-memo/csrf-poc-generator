package com.adminsec.csrfpoc;

import burp.api.montoya.persistence.Preferences;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class GeneratorSettingsTest {
    @Test
    void safeDefaultsEnableAutoSubmitWithoutTokenRemoval() {
        Preferences preferences = mock(Preferences.class);
        when(preferences.getBoolean("csrfPocGenerator.autoSubmit")).thenReturn(null);
        when(preferences.getBoolean("csrfPocGenerator.stripCsrfParameters")).thenReturn(null);
        GeneratorSettings settings = GeneratorSettings.load(preferences);
        assertEquals(CsrfTechnique.AUTO, settings.options().technique());
        assertTrue(settings.options().autoSubmit());
        assertFalse(settings.options().stripCsrfParameters());
    }

    @Test
    void loadsAndPersistsExplicitOptions() {
        Preferences preferences = mock(Preferences.class);
        when(preferences.getString("csrfPocGenerator.technique")).thenReturn("XHR");
        when(preferences.getBoolean("csrfPocGenerator.autoSubmit")).thenReturn(false);
        when(preferences.getBoolean("csrfPocGenerator.stripCsrfParameters")).thenReturn(true);

        GeneratorSettings settings = GeneratorSettings.load(preferences);
        assertEquals(new PocOptions(CsrfTechnique.XHR, false, true), settings.options());
        settings.save(preferences);

        verify(preferences).setString("csrfPocGenerator.technique", "XHR");
        verify(preferences).setBoolean("csrfPocGenerator.autoSubmit", false);
        verify(preferences).setBoolean("csrfPocGenerator.stripCsrfParameters", true);
    }
}
