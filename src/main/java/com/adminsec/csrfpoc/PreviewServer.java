package com.adminsec.csrfpoc;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class PreviewServer implements AutoCloseable {
    private final SecureRandom random = new SecureRandom();
    private volatile String activePath = "/unavailable";
    private volatile byte[] activeHtml = new byte[0];
    private volatile boolean running;
    private ServerSocket serverSocket;
    private ExecutorService executor;

    public synchronized URI publish(String html) throws IOException {
        ensureStarted();
        byte[] token = new byte[24];
        random.nextBytes(token);
        activeHtml = (html == null ? "" : html).getBytes(StandardCharsets.UTF_8);
        activePath = "/csrf-poc/" + HexFormat.of().formatHex(token);
        return URI.create("http://127.0.0.1:" + serverSocket.getLocalPort() + activePath);
    }

    private void ensureStarted() throws IOException {
        if (serverSocket != null) return;
        serverSocket = new ServerSocket();
        serverSocket.bind(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 4);
        running = true;
        executor = Executors.newSingleThreadExecutor(runnable -> {
            Thread thread = new Thread(runnable, "csrf-poc-preview");
            thread.setDaemon(true);
            return thread;
        });
        executor.execute(this::serve);
    }

    private void serve() {
        while (running) {
            try (Socket socket = serverSocket.accept()) {
                socket.setSoTimeout(3_000);
                handle(socket);
            } catch (SocketException closed) {
                if (running) closeAfterFailure();
            } catch (IOException ignored) {
                // A malformed or abandoned loopback request must not terminate the preview server.
            }
        }
    }

    private void handle(Socket socket) throws IOException {
        BufferedReader reader = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.ISO_8859_1));
        String requestLine = reader.readLine();
        if (requestLine == null) return;
        String[] components = requestLine.split(" ", 3);
        if (components.length != 3) { respond(socket.getOutputStream(), 400, "Bad Request", false, new byte[0], null); return; }
        String method = components[0];
        String path = requestPath(components[1]);
        for (int count = 0; count < 100; count++) {
            String line = reader.readLine();
            if (line == null || line.isEmpty()) break;
        }
        if (!method.equals("GET") && !method.equals("HEAD")) {
            respond(socket.getOutputStream(), 405, "Method Not Allowed", false, new byte[0], "Allow: GET, HEAD\r\n");
            return;
        }
        if (!path.equals(activePath)) {
            respond(socket.getOutputStream(), 404, "Not Found", false, new byte[0], null);
            return;
        }
        byte[] body = activeHtml;
        respond(socket.getOutputStream(), 200, "OK", method.equals("GET"), body,
                "Content-Type: text/html; charset=utf-8\r\n"
                        + "Cache-Control: no-store, max-age=0\r\n"
                        + "Pragma: no-cache\r\n"
                        + "X-Content-Type-Options: nosniff\r\n");
    }

    private static String requestPath(String target) {
        try {
            URI uri = URI.create(target);
            String path = uri.getRawPath();
            return path == null || path.isEmpty() ? "/" : path;
        } catch (IllegalArgumentException invalid) {
            int query = target.indexOf('?');
            return query < 0 ? target : target.substring(0, query);
        }
    }

    private static void respond(OutputStream output, int status, String reason, boolean writeBody,
                                byte[] body, String extraHeaders) throws IOException {
        String headers = "HTTP/1.1 " + status + " " + reason + "\r\n"
                + "Connection: close\r\n"
                + "Content-Length: " + body.length + "\r\n"
                + (extraHeaders == null ? "" : extraHeaders)
                + "\r\n";
        output.write(headers.getBytes(StandardCharsets.ISO_8859_1));
        if (writeBody) output.write(body);
        output.flush();
    }

    private synchronized void closeAfterFailure() {
        running = false;
        activePath = "/unavailable";
        activeHtml = new byte[0];
        if (serverSocket != null) {
            try { serverSocket.close(); }
            catch (IOException ignored) { }
        }
        serverSocket = null;
    }

    @Override public synchronized void close() {
        running = false;
        activePath = "/unavailable";
        activeHtml = new byte[0];
        if (serverSocket != null) {
            try { serverSocket.close(); }
            catch (IOException ignored) { }
        }
        serverSocket = null;
        if (executor != null) executor.shutdownNow();
        executor = null;
    }
}
