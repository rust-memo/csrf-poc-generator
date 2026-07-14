package com.adminsec.csrfpoc;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.RawEditor;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JDialog;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.List;

final class GeneratorDialog implements AutoCloseable {
    private final MontoyaApi api;
    private final PocGenerator generator;
    private final PreviewServer previewServer;
    private final GeneratorSettings settings;
    private final JDialog dialog;
    private final HttpRequestEditor requestEditor;
    private final RawEditor outputEditor;
    private final JComboBox<CsrfTechnique> technique = new JComboBox<>(CsrfTechnique.values());
    private final JCheckBox autoSubmit = new JCheckBox("Include auto-submit script");
    private final JCheckBox stripCsrf = new JCheckBox("Remove CSRF-like parameters");
    private final JTextArea warnings = new JTextArea(4, 80);
    private final JLabel status = new JLabel("Select a request in Burp to begin");
    private boolean generated;

    GeneratorDialog(MontoyaApi api, PocGenerator generator, PreviewServer previewServer) {
        this.api = api;
        this.generator = generator;
        this.previewServer = previewServer;
        settings = GeneratorSettings.load(api.persistence().preferences());
        requestEditor = api.userInterface().createHttpRequestEditor();
        outputEditor = api.userInterface().createRawEditor();
        outputEditor.setEditable(true);

        dialog = new JDialog(api.userInterface().swingUtils().suiteFrame(), "CSRF PoC Generator", false);
        dialog.setDefaultCloseOperation(JDialog.HIDE_ON_CLOSE);
        dialog.setContentPane(build());
        dialog.setSize(1100, 800);
        dialog.setMinimumSize(new java.awt.Dimension(760, 560));
        api.userInterface().applyThemeToComponent(dialog.getContentPane());
        loadSettings();
    }

    void showRequest(HttpRequest request) {
        if (!SwingUtilities.isEventDispatchThread()) {
            SwingUtilities.invokeLater(() -> showRequest(request));
            return;
        }
        requestEditor.setRequest(request);
        requestEditor.setCaretPosition(0);
        regenerate(false);
        if (!dialog.isVisible()) dialog.setLocationRelativeTo(api.userInterface().swingUtils().suiteFrame());
        dialog.setVisible(true);
        dialog.toFront();
    }

    private JPanel build() {
        JPanel root = new JPanel(new BorderLayout(6, 6));
        root.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        JPanel controls = new JPanel(new FlowLayout(FlowLayout.LEFT));
        controls.add(new JLabel("Technique:"));
        controls.add(technique);
        controls.add(autoSubmit);
        controls.add(stripCsrf);
        controls.add(button("Regenerate", () -> regenerate(true)));
        controls.add(button("Copy HTML", this::copyHtml));
        controls.add(button("Save HTML…", this::saveHtml));
        controls.add(button("Test in browser…", this::preview));

        JPanel requestPanel = new JPanel(new BorderLayout());
        requestPanel.setBorder(BorderFactory.createTitledBorder("Editable HTTP request"));
        requestPanel.add(requestEditor.uiComponent(), BorderLayout.CENTER);

        warnings.setEditable(false);
        warnings.setLineWrap(true);
        warnings.setWrapStyleWord(true);
        warnings.setFont(new Font(Font.SANS_SERIF, Font.PLAIN, 12));
        JPanel outputPanel = new JPanel(new BorderLayout(4, 4));
        outputPanel.setBorder(BorderFactory.createTitledBorder("Editable CSRF PoC HTML"));
        JScrollPane warningScroll = new JScrollPane(warnings);
        warningScroll.setBorder(BorderFactory.createTitledBorder("Compatibility warnings"));
        outputPanel.add(warningScroll, BorderLayout.NORTH);
        outputPanel.add(outputEditor.uiComponent(), BorderLayout.CENTER);

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, requestPanel, outputPanel);
        split.setResizeWeight(.42);
        split.setDividerLocation(310);

        status.setBorder(BorderFactory.createEmptyBorder(4, 4, 0, 4));
        root.add(controls, BorderLayout.NORTH);
        root.add(split, BorderLayout.CENTER);
        root.add(status, BorderLayout.SOUTH);
        return root;
    }

    private void loadSettings() {
        PocOptions options = settings.options();
        technique.setSelectedItem(options.technique());
        autoSubmit.setSelected(options.autoSubmit());
        stripCsrf.setSelected(options.stripCsrfParameters());
    }

    private PocOptions currentOptions() {
        CsrfTechnique selected = (CsrfTechnique) technique.getSelectedItem();
        return new PocOptions(selected, autoSubmit.isSelected(), stripCsrf.isSelected());
    }

    private void regenerate(boolean confirmOverwrite) {
        if (confirmOverwrite && generated && outputEditor.isModified()) {
            int answer = JOptionPane.showConfirmDialog(dialog,
                    "Regenerate and replace your edited HTML?", "Replace edited PoC",
                    JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE);
            if (answer != JOptionPane.OK_OPTION) return;
        }
        try {
            HttpRequest request = requestEditor.getRequest();
            if (request == null) throw new IllegalArgumentException("No HTTP request is selected");
            PocOptions options = currentOptions();
            PocResult result = generator.generate(request, options);
            outputEditor.setContents(ByteArray.byteArray(result.html()));
            outputEditor.setCaretPosition(0);
            showWarnings(result.warnings());
            settings.update(options);
            settings.save(api.persistence().preferences());
            status.setText(options.technique() == CsrfTechnique.AUTO
                    ? "Auto selected: " + result.technique() : "Generated using: " + result.technique());
            generated = true;
        } catch (RuntimeException error) {
            api.logging().logToError("CSRF PoC generation failed", error);
            showError("Could not generate the PoC", error);
        }
    }

    private void showWarnings(List<String> values) {
        if (values.isEmpty()) warnings.setText("No compatibility warning was identified.");
        else warnings.setText(values.stream().map(value -> "• " + value).reduce((a, b) -> a + "\n" + b).orElse(""));
        warnings.setCaretPosition(0);
    }

    private String outputText() {
        return new String(outputEditor.getContents().getBytes(), StandardCharsets.UTF_8);
    }

    private void copyHtml() {
        String html = outputText();
        if (html.isBlank()) return;
        try {
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(html), null);
            status.setText("HTML copied to clipboard");
        } catch (RuntimeException error) { showError("Could not copy HTML", error); }
    }

    private void saveHtml() {
        String html = outputText();
        if (html.isBlank()) return;
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Save CSRF PoC HTML");
        chooser.setSelectedFile(new java.io.File("csrf-poc.html"));
        if (chooser.showSaveDialog(dialog) != JFileChooser.APPROVE_OPTION) return;
        Path path = chooser.getSelectedFile().toPath();
        if (!path.getFileName().toString().toLowerCase(java.util.Locale.ROOT).endsWith(".html")) {
            path = path.resolveSibling(path.getFileName() + ".html");
        }
        if (Files.exists(path)) {
            int answer = JOptionPane.showConfirmDialog(dialog, "Overwrite this file?\n" + path,
                    "Confirm overwrite", JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE);
            if (answer != JOptionPane.OK_OPTION) return;
        }
        try {
            Files.writeString(path, html, StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE);
            status.setText("Saved: " + path);
        } catch (IOException | RuntimeException error) { showError("Could not save HTML", error); }
    }

    private void preview() {
        String html = outputText();
        if (html.isBlank()) return;
        try {
            URI uri = previewServer.publish(html);
            JTextField link = new JTextField(uri.toString(), 52);
            link.setEditable(false);
            link.setCaretPosition(0);
            JPanel panel = new JPanel(new BorderLayout(4, 8));
            panel.add(new JLabel("Copy this loopback-only URL and open it in Burp Browser:"), BorderLayout.NORTH);
            panel.add(link, BorderLayout.CENTER);
            Object[] choices = {"Copy URL", "Close"};
            int choice = JOptionPane.showOptionDialog(dialog, panel, "Test CSRF PoC in browser",
                    JOptionPane.DEFAULT_OPTION, JOptionPane.INFORMATION_MESSAGE, null, choices, choices[0]);
            if (choice == 0) {
                Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(uri.toString()), null);
                status.setText("Preview URL copied; open it in Burp Browser when ready");
            }
        } catch (IOException | RuntimeException error) { showError("Could not start browser preview", error); }
    }

    private void showError(String title, Throwable error) {
        String message = error == null || error.getMessage() == null || error.getMessage().isBlank()
                ? (error == null ? "Unknown error" : error.getClass().getSimpleName()) : error.getMessage();
        JOptionPane.showMessageDialog(dialog, message, title, JOptionPane.ERROR_MESSAGE);
    }

    private static JButton button(String label, Runnable action) {
        JButton button = new JButton(label);
        button.addActionListener(ignored -> action.run());
        return button;
    }

    @Override public void close() {
        if (SwingUtilities.isEventDispatchThread()) dialog.dispose();
        else SwingUtilities.invokeLater(dialog::dispose);
    }
}
