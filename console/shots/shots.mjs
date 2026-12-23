// shots.mjs -- the first screen of the /ui/ page, as a picture in two sizes.
//
//   node shots.mjs --ui <page build> --out <folder>
//
// Writes first-screen-390x844.png (phone) and first-screen-1440x900.png (desk) into <folder>.
// The page is served by stand-in.mjs (read its head: recorded answers, no bus, no reader).
//
// Exit 0: both pictures written and the page passed every check below.
// Exit 1: the page was blank, showed a failed read, ran over the side of the screen, had no
//         font to draw with, or the browser reported an error. The pictures are written first
//         whenever the page opened at all, which helps on a desk. The build service copies
//         files out of a green row only, so on a red row the pictures are lost and the log
//         lines (the header, the text on screen, what was wrong) are all there is to read.
// Exit 2: the run could not start (no page build, a fixture with no answer in it, no browser).
//
// playwright-core is looked up the CommonJS way so that NODE_PATH is honoured; an `import`
// would ignore it. SHOTS_CHROMIUM names the browser binary when it is not where
// playwright-core expects it.
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { start } from "./stand-in.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const SIZES = [
  { width: 390, height: 844, what: "phone" },
  { width: 1440, height: 900, what: "desk" },
];
// The first screen has five panes: what needs you, the work, the agents, the feed, the refusals.
const PANES = 5;
// Below this a PNG of either size is one flat colour.
const FLAT = 4096;

function flag(name, otherwise) {
  const at = process.argv.indexOf(name);
  return at > 0 && process.argv[at + 1] ? process.argv[at + 1] : otherwise;
}

function stop(code, said) {
  console.error(`shots: ${said}`);
  process.exit(code);
}

/// What is on the page, read inside the browser.
function look() {
  const text = (el) => (el ? el.innerText.trim() : "");
  const first = document.querySelector("section.first");
  const drawn = (letter) => {
    const canvas = document.createElement("canvas");
    canvas.width = 48;
    canvas.height = 48;
    const pen = canvas.getContext("2d");
    pen.font = `32px ${getComputedStyle(document.body).fontFamily}`;
    pen.fillText(letter, 6, 36);
    return canvas.toDataURL();
  };
  return {
    header: text(document.querySelector("header")),
    first: text(first),
    panes: first ? first.querySelectorAll(".fs-pane").length : 0,
    cards: first ? first.querySelectorAll(".fs-card").length : 0,
    failed: [...document.querySelectorAll(".fs-failed")].map(text),
    across: document.documentElement.scrollWidth,
    screen: window.innerWidth,
    // With no font in the image every letter is the same empty box.
    fontless: drawn("A") === drawn("B"),
  };
}

async function shoot(browser, base, out, size) {
  const name = `first-screen-${size.width}x${size.height}.png`;
  const wrong = [];
  const context = await browser.newContext({
    viewport: { width: size.width, height: size.height },
    deviceScaleFactor: 1,
  });
  const page = await context.newPage();
  const icon = (url) => url.endsWith("/favicon.ico");
  page.on("pageerror", (e) => wrong.push(`script error: ${e.message}`));
  page.on("console", (m) => {
    if (m.type() === "error" && !icon(m.location().url || "")) wrong.push(`console error: ${m.text()}`);
  });
  page.on("response", (r) => {
    if (r.status() >= 400 && !icon(r.url())) wrong.push(`${r.status()} ${new URL(r.url()).pathname}`);
  });

  try {
    await page.goto(`${base}/ui/`, { waitUntil: "load", timeout: 30000 });
    // A card means the overview and the roster were both read and drawn.
    await page.waitForSelector("section.first .fs-card", { timeout: 30000 }).catch(() => {
      wrong.push("no agent card was drawn within 30 s");
    });
    // The other reads were sent at the same moment; give them the time to land and be drawn.
    await page.waitForTimeout(1500);
    const seen = await page.evaluate(look);
    const file = path.join(out, name);
    await page.screenshot({ path: file, fullPage: false });
    const bytes = fs.statSync(file).size;

    if (seen.first === "") wrong.push("the first screen is blank");
    if (seen.panes < PANES) wrong.push(`${seen.panes} of ${PANES} panes drawn`);
    for (const said of seen.failed) wrong.push(`a read failed on screen: ${said}`);
    if (seen.across > seen.screen) wrong.push(`the page is ${seen.across} px across on a ${seen.screen} px screen`);
    if (seen.fontless) wrong.push("no font in this image: every letter is drawn as the same box");
    if (bytes < FLAT) wrong.push(`${name} is ${bytes} bytes: one flat colour`);

    console.log(`shots: ${name} (${size.what}) ${bytes} bytes, ${seen.panes} panes, ${seen.cards} cards`);
    console.log(`shots:   header: ${seen.header.replace(/\s+/g, " ").slice(0, 300)}`);
    console.log(`shots:   screen: ${seen.first.replace(/\s+/g, " ").slice(0, 600)}`);
  } catch (e) {
    wrong.push(`the page did not open: ${e.message.split("\n")[0]}`);
  } finally {
    await context.close();
  }
  for (const said of wrong) console.error(`shots: ${name}: ${said}`);
  return wrong.length;
}

const ui = path.resolve(flag("--ui", path.join(here, "..", "web-ui")));
const out = path.resolve(flag("--out", "/work/out"));

let chromium;
try {
  ({ chromium } = createRequire(import.meta.url)("playwright-core"));
} catch (e) {
  stop(2, `playwright-core was not found (it is looked up through NODE_PATH): ${e.message.split("\n")[0]}`);
}

let served;
try {
  served = await start({
    ui,
    answers: path.join(here, "answers"),
    served: path.join(here, "..", "web", "test", "fixtures", "served"),
    reader: path.join(here, "..", "plasma-core-console"),
  });
} catch (e) {
  stop(2, e.message);
}

let browser;
try {
  browser = await chromium.launch({ executablePath: process.env.SHOTS_CHROMIUM || undefined });
} catch (e) {
  await served.close();
  stop(2, `the browser did not start: ${e.message.split("\n")[0]}`);
}

fs.mkdirSync(out, { recursive: true });
console.log("shots: the page is the real build; the answers are recorded ones, served by a stand-in.");
console.log("shots: no bus and no reader ran, and the ledger served is empty, so the header checks nothing.");

let wrong = 0;
try {
  for (const size of SIZES) wrong += await shoot(browser, served.url, out, size);
} finally {
  await browser.close();
  await served.close();
}
console.log(`shots: asked of the stand-in: ${[...new Set(served.asked)].join(", ")}`);
if (wrong > 0) stop(1, `${wrong} thing(s) wrong; the pictures in ${out} show the page as it was`);
console.log(`shots: OK, two pictures in ${out}`);
