package com.adminsec.csrfpoc;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Registration;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;

import javax.swing.JMenuItem;
import javax.swing.SwingUtilities;
import java.awt.Component;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

public final class CsrfPocGeneratorExtension implements BurpExtension {
    private MontoyaApi api;
    private final PocGenerator generator = new PocGenerator();
    private final PreviewServer previewServer = new PreviewServer();
    private final AtomicBoolean unloaded = new AtomicBoolean();
    private volatile GeneratorDialog dialog;
    private Registration contextRegistration;

    @Override public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName("CSRF PoC Generator");
        contextRegistration = api.userInterface().registerContextMenuItemsProvider(new Menu());
        api.extension().registerUnloadingHandler(this::unload);
        api.logging().logToOutput("CSRF PoC Generator 1.0.0 loaded. Right-click any HTTP request and choose Generate CSRF PoC.");
        api.logging().logToOutput("Generated PoCs never include Cookie or Authorization headers and are never sent automatically by the extension.");
    }

    private void show(HttpRequest request) {
        if (unloaded.get()) return;
        SwingUtilities.invokeLater(() -> {
            if (unloaded.get()) return;
            try {
                GeneratorDialog current = dialog;
                if (current == null) {
                    current = new GeneratorDialog(api, generator, previewServer);
                    dialog = current;
                }
                current.showRequest(request);
            } catch (RuntimeException error) {
                api.logging().logToError("Could not open CSRF PoC Generator", error);
            }
        });
    }

    private void unload() {
        if (!unloaded.compareAndSet(false, true)) return;
        if (contextRegistration != null && contextRegistration.isRegistered()) contextRegistration.deregister();
        GeneratorDialog current = dialog;
        if (current != null) current.close();
        previewServer.close();
    }

    private final class Menu implements ContextMenuItemsProvider {
        @Override public List<Component> provideMenuItems(ContextMenuEvent event) {
            Optional<HttpRequest> selected = selectedRequest(event);
            if (selected.isEmpty()) return List.of();
            HttpRequest retained = retain(selected.get());
            JMenuItem item = new JMenuItem("Generate CSRF PoC");
            item.addActionListener(ignored -> show(retained));
            return List.of(item);
        }

        private HttpRequest retain(HttpRequest request) {
            try { return request.copyToTempFile(); }
            catch (RuntimeException unavailable) { return request; }
        }

        private Optional<HttpRequest> selectedRequest(ContextMenuEvent event) {
            List<HttpRequestResponse> messages = event.selectedRequestResponses();
            if (!messages.isEmpty() && messages.get(0) != null && messages.get(0).request() != null) {
                return Optional.of(messages.get(0).request());
            }
            return event.messageEditorRequestResponse()
                    .map(value -> value.requestResponse())
                    .map(HttpRequestResponse::request);
        }
    }
}
