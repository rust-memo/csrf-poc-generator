# CSRF PoC Generator

A standalone Java extension that brings a Professional-style CSRF proof-of-concept workflow to Burp Suite Community. Right-click an HTTP request anywhere in Burp and choose **Generate CSRF PoC** to open an editable request and editable HTML generator.

Use this extension only against applications you own or are explicitly authorized to test.

## Features

- Auto-selects between a standard HTML form, a `text/plain` form, and cross-origin XHR.
- Supports GET, URL-encoded POST, multipart forms and file placeholders, raw JSON/XML bodies, and non-standard HTTP methods.
- Shows explicit warnings when a technique changes the request or is likely to require CORS preflight.
- Provides editable request and HTML panes, Regenerate, auto-submit, optional CSRF-like parameter removal, Copy, Save, and Test in browser actions.
- Serves browser previews only on `127.0.0.1` at a new random path, with caching disabled.
- Never copies `Cookie`, `Authorization`, or other browser-controlled credential headers into generated HTML.
- Never sends the selected request automatically. A target request occurs only after the user opens or submits the generated PoC.

## Build

Java 17 or later is required:

```bash
./gradlew clean test jar
```

Load this file into Burp:

```text
build/libs/csrf-poc-generator-1.0.0.jar
```

## Install

1. Open **Extensions > Installed > Add**.
2. Select extension type **Java**.
3. Select `csrf-poc-generator-1.0.0.jar`.
4. Right-click a request in Proxy history, Repeater, Logger, or another HTTP message view.
5. Choose **Generate CSRF PoC**.

## Technique behavior

- **Auto:** Selects the closest browser-representable technique and reports the chosen technique.
- **HTML form:** Best for GET, URL-encoded POST, and semantic multipart forms.
- **Plain text form:** Can reproduce some raw bodies after changing `Content-Type` to `text/plain`; browsers append a line ending.
- **Cross-origin XHR:** Preserves arbitrary methods and bodies, but CORS, preflight, and SameSite cookie rules may prevent exploitation.

The generated HTML is a testing aid, not proof of a CSRF vulnerability. Confirm the actual server-side state using a test account.

## العربية

الإضافة تضيف خيار **Generate CSRF PoC** عند الضغط بالزر الأيمن على أي طلب داخل Burp. يمكنك تعديل الطلب، إعادة توليد HTML، نسخه أو حفظه، ثم استخدام رابط المعاينة المحلي داخل Burp Browser.

لا تنسخ الإضافة Cookie أو Authorization إلى ملف PoC، ولا ترسل أي طلب إلى الهدف بنفسها. فتح صفحة PoC مع تفعيل auto-submit قد يرسل الطلب من المتصفح، لذلك استخدمها فقط على أهداف مصرح لك باختبارها.

## License

MIT
