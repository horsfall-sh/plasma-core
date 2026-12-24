// stand-in.mjs -- serves the built /ui/ page and recorded answers, for the picture row only.
//
// It is NOT the reader and it never runs beside one. There is no bus behind it: every answer is
// a file, read once at start. What each route answers with:
//
//   /ui/, /ui/<file>                 the page as console/build-ui.sh built it (console/web-ui)
//   /api/overview, /api/security     the reader's own answers, as its tests pin them
//                                    (web/test/fixtures/served, checked by served_shape.rs)
//   /api/pins, /api/health,          shots/answers: a reader with an empty ledger, so the header
//   /api/ledger                      has nothing to check and draws nothing as checked
//   /api/expected, /desk/terminals   shots/answers: the roster the reader's tests use, and the
//                                    desk's list of terminals
//   /api/live                        an open stream with no entry, and the reader's quiet event
//
// The page does its own checking in the browser, so nothing here can make a mark green: an empty
// ledger gives "no entry to check". The response headers are the reader's, and the content
// security policy is read out of the reader's source, so the picture is taken under the policy
// the page really runs under.
import fs from "node:fs";
import http from "node:http";
import path from "node:path";

const TYPES = {
  html: "text/html; charset=utf-8",
  js: "text/javascript; charset=utf-8",
  css: "text/css; charset=utf-8",
  wasm: "application/wasm",
  json: "application/json",
  svg: "image/svg+xml",
  ico: "image/x-icon",
  woff2: "font/woff2",
};

/// One `pub const NAME: &str = "..."` out of the reader's http.rs, with Rust's line
/// continuations (a backslash, the line end and the next line's indent) taken out.
export function policy(source, name) {
  const found = new RegExp(`pub const ${name}: &str = "((?:[^"\\\\]|\\\\[\\s\\S])*)";`).exec(source);
  if (!found) throw new Error(`no ${name} in the reader's http.rs`);
  return found[1].replace(/\\\r?\n\s*/g, "");
}

/// The files of the page build, by name. A request is answered by looking its name up here and
/// never by joining it onto a folder, as the reader does.
function pageFiles(dir) {
  const files = new Map();
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (!entry.isFile()) continue;
    const type = TYPES[path.extname(entry.name).slice(1)];
    if (type) files.set(entry.name, { body: fs.readFileSync(path.join(dir, entry.name)), type });
  }
  return files;
}

/// One recorded answer. An empty object is the placeholder a fixture holds before the reader's
/// answer has been copied in; a picture drawn from it would show an empty screen as if it were
/// a quiet one, so it is refused here.
function recorded(file) {
  const text = fs.readFileSync(file, "utf8");
  const value = JSON.parse(text);
  if (value === null || typeof value !== "object" || Object.keys(value).length === 0) {
    throw new Error(`${file} holds no answer yet`);
  }
  return Buffer.from(text);
}

/// Start the stand-in on a free loopback port. `asked` lists every request and its status.
export function start({ ui, answers, served, reader }) {
  const source = fs.readFileSync(path.join(reader, "src", "http.rs"), "utf8");
  const strict = policy(source, "CSP");
  const loose = policy(source, "UI_CSP");
  const files = pageFiles(ui);
  if (!files.has("index.html")) throw new Error(`no index.html in ${ui}: build the page first`);
  const routes = new Map([
    ["/api/pins", recorded(path.join(answers, "pins.json"))],
    ["/api/health", recorded(path.join(answers, "health.json"))],
    ["/api/ledger", recorded(path.join(answers, "ledger.json"))],
    ["/api/expected", recorded(path.join(answers, "expected.json"))],
    ["/desk/terminals", recorded(path.join(answers, "terminals.json"))],
    ["/api/overview", recorded(path.join(served, "overview.json"))],
    ["/api/security", recorded(path.join(served, "security.json"))],
  ]);
  const asked = [];

  const server = http.createServer((req, res) => {
    const where = new URL(req.url, "http://stand-in").pathname;
    const page = where === "/ui" || where.startsWith("/ui/");
    const head = {
      Connection: "close",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      "Content-Security-Policy": page ? loose : strict,
    };
    const answer = (status, type, body) => {
      asked.push(`${status} ${req.method} ${where}`);
      res.writeHead(status, { ...head, "Content-Type": type, "Content-Length": body.length });
      res.end(body);
    };
    const text = (status, said) => answer(status, "text/plain; charset=utf-8", Buffer.from(said));

    if (req.method !== "GET") return text(405, "the stand-in answers GET only\n");
    if (where === "/api/live") {
      asked.push(`200 GET ${where}`);
      res.writeHead(200, { ...head, "Content-Type": "text/event-stream" });
      res.write("retry: 1000\n\n");
      // The reader's sign of life on a feed with nothing to say. Without it the page takes
      // the feed for lost after 30 seconds and the picture would read "disconnected".
      const quiet = setInterval(() => res.write("event: quiet\ndata: {}\n\n"), 15000);
      quiet.unref();
      res.on("close", () => clearInterval(quiet));
      return undefined;
    }
    if (page) {
      const name = where === "/ui" || where === "/ui/" ? "index.html" : where.slice("/ui/".length);
      const file = files.get(name);
      return file ? answer(200, file.type, file.body) : text(404, "not in the UI build\n");
    }
    const body = routes.get(where);
    return body ? answer(200, "application/json", body) : text(404, "the stand-in has no such route\n");
  });

  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      resolve({
        url: `http://127.0.0.1:${server.address().port}`,
        asked,
        close: () =>
          new Promise((done) => {
            server.close(() => done());
            server.closeAllConnections();
          }),
      });
    });
  });
}
