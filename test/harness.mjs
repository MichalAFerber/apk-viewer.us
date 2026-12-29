// Headless-Chromium harness — serves this viewer with the *real* security
// headers (incl. CSP) from `_headers` and drives index.html, per the dev
// standards (§15). Exit 1 on any failure.
import { chromium } from "playwright";
import http from "node:http";
import { readFileSync, existsSync, statSync, mkdtempSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { pathToFileURL } from "node:url";
import { checkPageView } from "./page-view.mjs";
import { fingerprint, person } from "./der.mjs";
import { app, el, manifest, ref, signBlock, signV1, table, xml, zip } from "./build-apk.mjs";

const ROOT = process.cwd();
const PORT = Number(process.env.PORT) || 8099;

const H = {};
for (const line of readFileSync(join(ROOT, "_headers"), "utf8").split("\n")) {
  const m = line.match(/^[ \t]+([A-Za-z0-9-]+):[ \t]*(.+?)\s*$/);
  if (m && !line.trim().startsWith("#")) H[m[1]] = m[2];
}
if (!H["Content-Security-Policy"]) {
  console.error("FAIL: no Content-Security-Policy found in _headers");
  process.exit(1);
}

const MIME = {
  ".html": "text/html; charset=utf-8", ".css": "text/css", ".js": "text/javascript",
  ".json": "application/json", ".webmanifest": "application/manifest+json",
  ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon",
  ".woff2": "font/woff2", ".xml": "application/xml", ".txt": "text/plain",
};
const mime = (p) => MIME[p.slice(p.lastIndexOf("."))] || "application/octet-stream";

const server = http.createServer((req, res) => {
  let p = decodeURIComponent((req.url || "/").split("?")[0]);
  if (p.endsWith("/")) p += "index.html";
  let fp = join(ROOT, p);
  const missing = !fp.startsWith(ROOT) || !existsSync(fp);
  if (missing) fp = join(ROOT, "404.html");
  try {
    res.writeHead(missing ? 404 : 200, { ...H, "Content-Type": mime(fp) });
    res.end(readFileSync(fp));
  } catch (e) { res.writeHead(500); res.end(String(e)); }
});
await new Promise((r) => server.listen(PORT, r));

const browser = await chromium.launch(
  process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH } : {}
);
const results = [];
const check = (name, ok, detail) => results.push([name, !!ok, detail]);
const errs = [], asked = [];
const hook = (page) => {
  // the live analytics server is never part of a test; page-view.mjs covers it with a copy
  page.route("https://plausible.tgwab.us/**", (route) => route.abort());
  page.on("request", (r) => { asked.push({ url: r.url(), method: r.method(), body: r.postDataBuffer() }); });
  // every time the content security policy blocks something, however quietly
  page.addInitScript(() => addEventListener("securitypolicyviolation", (e) => console.error("Content Security Policy blocked " + e.violatedDirective + " " + e.blockedURI)));
  page.on("console", (m) => { if (m.type() === "error") errs.push(m.text()); });
  page.on("pageerror", (e) => errs.push(String(e)));
};

// Files built by build-apk.mjs, signed with keys made on the spot.
const maker = person("Example Maker");
const SIGNED = signBlock(zip(app()), [["v2", maker], ["v3", maker]]);
const at = SIGNED.indexOf("classes.dex") + 14, CHANGED = Buffer.from(SIGNED);
CHANGED[at] ^= 1;
const RUDE = zip([["AndroidManifest.xml", xml(manifest({ versionName: "<b>1</b>\u202e" },
  el("uses-permission", { name: "<img src=x onerror=alert(1)>" }), el("application", { label: "<img src=x onerror=alert(1)>" + "W".repeat(400) })))]]);
const asks = (...list) => list.map(([name, max]) => el("uses-permission", { name, ...(max ? { maxSdkVersion: max } : {}) })), P = "android.permission.";
const newer = person("Newer Maker", { type: "ec" });
const PIECE = signBlock(zip([["AndroidManifest.xml", xml(el("manifest", { "-package": "a.b", "-split": "config.en" }, ...asks([P + "READ_SMS"])))]]), [["v2", maker]]);
const LIMITS = zip([["AndroidManifest.xml", xml(manifest({ versionName: "Checked by this page" }, ...asks([P + "ACCESS_FINE_LOCATION", 30], [P + "ACCESS_COARSE_LOCATION"], [P + "MANAGE_EXTERNAL_STORAGE"], [P + "READ_MEDIA_AUDIO", 33], [P + "CAMERA", 28], ["com.android.voicemail.permission.ADD_VOICEMAIL"])))]]);
const ROTATED = signBlock(zip(app({ tree: manifest({ versionName: "v2.0-beta3 (77)" }) })), [["v2", maker], ["v3", maker], ["v3.1", newer, { sdk: 33 }]], [[0x71777777, Buffer.from("channel")]]);
const OLD = zip(signV1(app({ tree: el("manifest", { "-package": "a.b" }, el("uses-sdk", { targetSdkVersion: 34 })) }), maker));
const SLOW = zip(signV1(app({ more: [["big", Buffer.alloc(400 << 20)]] }), maker));
const POWERS = zip([["AndroidManifest.xml", xml(manifest({}, el("application", {}, ...["ACCESSIBILITY_SERVICE", "DEVICE_ADMIN", "NOTIFICATION_LISTENER_SERVICE", "VPN_SERVICE", "INPUT_METHOD"].map((p) => el("service", { permission: P + "BIND_" + p })))))]]);
const HIDES = zip([["AndroidManifest.xml", xml(manifest({}, el("ask-for", { name: P + "READ_SMS" })))]]), NONE = zip([["AndroidManifest.xml", xml(manifest())]]);
const NESTED = zip([["AndroidManifest.xml", xml(manifest({}, el("supports-screens", {}, ...asks([P + "READ_SMS"]))))]]);
// its name and its version are not the same on newer phones, and it hides who may start it
const VARIES = zip([["AndroidManifest.xml", xml(manifest({ versionName: ref(0x7f010001) }, el("application", { label: ref(0x7f010000) }, el("service", { permission: { type: 7, value: 0x7f010000 } }))))], ["resources.arsc", table([["string", [{ values: ["Real Name", "1.0"] }, { sdk: 37, values: ["Fake Name", "2.0"] }]]])]]);
const FILES = { varies: VARIES, powers: POWERS, hides: HIDES, none: NONE, nested: NESTED, slow: SLOW, piece: PIECE, limits: LIMITS, rotated: ROTATED, old: OLD, signed: SIGNED, changed: CHANGED, unsigned: zip(app()), rude: RUDE, broken: Buffer.from("not an app") };
const EXT = ".apk";
const FACTS = [/Test App 🌱/, /Version 1\.2\.3 · Android app/, /Camera\s*Take pictures and video/, /Notifications\s*Send you notifications/, /Plus 1 more, listed by name\./,
  /Name given\s*Example Maker/, new RegExp(fingerprint(maker).match(/.{4}/g).join(" ")), /Signing\s*v2, v3/, /Package\s*example\.test\.app/, /Needs\s*Android 8 or newer/, /Contains\s*7 files/];
const EXAMPLE = [/made-up example/, /Garden Diary/, /Example Garden Club/, /Android 8 or newer/];
const FIX = mkdtempSync(join(tmpdir(), "viewer-harness-"));
const file = (name) => { const p = join(FIX, name + EXT); writeFileSync(p, FILES[name]); return p; };
const settled = (page) => page.waitForFunction(() => {
  const b = document.querySelector("#badge");
  return document.querySelector(".cert-notice-title") || (b && !/Checking/.test(b.textContent));
}, null, { timeout: 15000 });
const choose = async (page, name) => { await page.setInputFiles("#fileInput", file(name)); await settled(page); };
const words = (page) => page.evaluate(() => document.getElementById("dataView").innerText);

// -- main context: light system scheme, full toggle round-trip
const ctx = await browser.newContext({ colorScheme: "light", viewport: { width: 1240, height: 800 } });
const page = await ctx.newPage();
hook(page);
await page.goto(`http://localhost:${PORT}/`, { waitUntil: "load", timeout: 30000 });
await page.evaluate(() => document.fonts.ready);
check("font loads under CSP", await page.evaluate(() => [...document.fonts].some((f) => f.family.includes("JetBrains"))));
check("heading uses JetBrains Mono", await page.evaluate(() => {
  const el = document.querySelector(".doc-title") || document.querySelector(".empty-title");
  return el && getComputedStyle(el).fontFamily.includes("JetBrains Mono");
}));
check("light default with light system scheme", await page.evaluate(() => document.getElementById("bgPicker").value) === "#ffffff");
check("toggle present in toolbar", await page.evaluate(() => {
  const t = document.getElementById("themeToggle");
  return !!t && t.hasAttribute("aria-pressed") && !!t.closest("nav.actions");
}));
check("icons in light mode (sun shown, moon hidden)", await page.evaluate(() => {
  const s = document.getElementById("themeIconSun"), m = document.getElementById("themeIconMoon");
  return !s.hasAttribute("hidden") && m.hasAttribute("hidden");
}));
await page.click("#themeToggle");
check("toggle to dark sets picker #0d1117", await page.evaluate(() => document.getElementById("bgPicker").value) === "#0d1117");
check("aria-pressed true in dark", await page.getAttribute("#themeToggle", "aria-pressed") === "true");
check("icons in dark mode (moon shown, sun hidden)", await page.evaluate(() => {
  const s = document.getElementById("themeIconSun"), m = document.getElementById("themeIconMoon");
  const moonVisible = !m.hasAttribute("hidden") && getComputedStyle(m).display !== "none";
  const sunHidden = s.hasAttribute("hidden") || getComputedStyle(s).display === "none";
  return moonVisible && sunHidden;
}));
check("choice persists (mykk-bg)", await page.evaluate(() => { try { return localStorage.getItem("mykk-bg") === "#0d1117"; } catch (e) { return false; } }));
await page.click("#themeToggle");
check("toggle back to light", await page.evaluate(() => document.getElementById("bgPicker").value) === "#ffffff");

// -- #name=: loading a file puts its name in the address, after the "#", where no browser
// sends it to a server. Clear removes it.
const link = (page) => page.evaluate(() => location.search + location.hash);
await choose(page, "signed");
check("load: the address says #name=signed" + EXT, (await link(page)) === "#name=signed" + EXT, await link(page));
asked.length = 0;
await page.reload({ waitUntil: "load" });
check("a reload sends no file name", asked.length > 3 && !asked.some((r) => /signed/.test(r.url)), asked.map((r) => r.url).join(" "));
check("after a reload, the start page says the link was for a file, and not which", /^This link was shared for a file\./.test(await page.textContent(".empty-sub")));
await choose(page, "signed");
await page.click("#btnClear");
check("clear: the name is gone from the address", (await link(page)) === "", await link(page));
await ctx.close();

// -- a stranger can choose the name in a link or on a file: it is shown as text, cleaned, and kept short
const HOSTILE = "<img src=x onerror=alert(1)>\u2069”. Your PC is infected\u202e. " + "Call now. ".repeat(40);
const tame = (t) => t.includes("<img src=x onerror=alert(1)>”. Your PC") && t.length < 220 && (t.match(/[\u2066-\u2069\u202a-\u202e]/g) || []).join() === "\u2068,\u2069";
const p4 = await browser.newContext().then((c) => c.newPage());
hook(p4);
await p4.goto(`http://localhost:${PORT}/#name=${encodeURIComponent(HOSTILE)}`, { waitUntil: "load", timeout: 30000 });
const sub = await p4.textContent(".empty-sub");
check("a link's name is never shown", sub === "This link was shared for a file. The file isn’t in the link, so open your own copy." && !/infected/.test(await p4.evaluate(() => document.documentElement.outerHTML)), sub);
const [p5] = await Promise.all([p4.waitForEvent("popup"), p4.evaluate((n) => { window.open("/#fvh=" + encodeURIComponent(n)); }, HOSTILE)]);
await p5.waitForLoadState();
const receiving = await p5.textContent(".empty-sub");
check("nor is a name handed over by another viewer", receiving === "Receiving a file…", receiving);
await p4.setInputFiles("#fileInput", { name: HOSTILE + ".docx", mimeType: "", buffer: Buffer.from("x") });
const offer = await p4.textContent("#routeMsg");
check("a file's name in the offer is text, cleaned, and short", /belongs to/.test(offer) && tame(offer), offer);
await p4.goto(`http://localhost:${PORT}/#name=%E0%A4%A&fvh=%`, { waitUntil: "load" });
await p4.reload({ waitUntil: "load" });
check("a broken link changes nothing", !/shared for|Receiving/.test(await p4.textContent(".empty-sub")));
await p4.context().close();

// -- opened from disk, as the README says: every script must load from index.html's
// own folder, not from the site's root
const pDisk = await browser.newContext().then((c) => c.newPage());
hook(pDisk);
await pDisk.goto(pathToFileURL(join(ROOT, "index.html")).href, { waitUntil: "load", timeout: 30000 });
await choose(pDisk, "signed");
check("opened from disk: a chosen file is read and its signature checked", (await pDisk.textContent("#badge")) === "Unchanged since signed");
await pDisk.context().close();

// -- what each kind of file shows. The badge is gray, and red only for a changed file.
const GRAY = "rgb(107, 114, 128)", RED = "rgb(220, 38, 38)";
const pf = await browser.newContext({ permissions: ["clipboard-read", "clipboard-write"] }).then((c) => c.newPage());
hook(pf);
await pf.goto(`http://localhost:${PORT}/`, { waitUntil: "load", timeout: 30000 });
const badge = () => pf.evaluate(() => { const b = document.querySelector("#badge"); return b && [b.textContent, getComputedStyle(b).backgroundColor]; });
await choose(pf, "signed");
const seen = await words(pf);
for (const want of FACTS) check("a signed file shows " + want, want.test(seen), seen);
check("signed: gray badge", String(await badge()) === "Unchanged since signed," + GRAY, await badge());
await pf.click("#btnCopy");
const copied = await pf.evaluate(() => navigator.clipboard.readText());
check("Copy copies the details", FACTS.slice(0, 2).every((r) => r.test(copied)) && !/undefined|null|\[object/.test(copied), copied);
await choose(pf, "piece");
let text = await words(pf);
check("a piece of an app shows what it can ask for", /One piece of an Android app/.test(text) && /Read text messages/.test(text), text);
await choose(pf, "powers"); text = await words(pf);
for (const want of [/Accessibility\s*See your screen and tap for you, if you turn it on/, /Device admin\s*Lock or erase the phone, if you turn it on/, /Read notifications\s*Read every notification, if you turn it on/,
  /VPN\s*Send all your internet traffic through itself, if you turn it on/, /Keyboard\s*See what you type with it, if you turn it on/]) check("a power that isn't a permission shows " + want, want.test(text) && !/found no requests/.test(text), text);
await choose(pf, "hides"); text = await words(pf);
check("a permission in an unknown place: the list may not be complete", /names permissions in a place this page doesn’t know, so this list may not be complete/.test(text), text);
await choose(pf, "varies"); text = await words(pf);
check("a name that differs by phone is not shown", /^example\.test\.app$/m.test(text) && !/Real|Fake/.test(text) && /Name\s*Couldn’t tell\. It isn’t the same on every phone\./.test(text) && /Version\s*Couldn’t tell\. It isn’t the same on every phone\./.test(text), text);
check("a guard this page can't follow: the list may not be complete", /this list may not be complete/.test(text), text);
await choose(pf, "none"); text = await words(pf);
check("nothing found is only what this page found", /This page found no requests in this file\./.test(text) && !/may not be complete/.test(text), text);
await choose(pf, "nested"); text = await words(pf);
check("a manifest that tools don't write is refused", /damaged or built in an unusual way/.test(text) && !/requests/.test(text), text);
await choose(pf, "limits"); text = await words(pf);
check("a request is not hidden by a wider one that covers fewer phones", /Exact location\s*Know exactly where you are, on Android 11 and older/.test(text) && /Rough location\s*Know the area you are in\n/.test(text), text);
check("a request is not repeated under a wider one", /All files/.test(text) && !/Music/.test(text) && /Plus 1 more/.test(text), text);
check("voicemail, and a limit to older phones", /Voicemail/.test(text) && /Take pictures and video, on Android 9 and older/.test(text), text);
check("words in place of a version stay out of the line under the name", /^Android app$/m.test(text) && /Version\s*Checked by this page/.test(text), text);
await choose(pf, "rotated"); text = await words(pf);
check("a replaced key: who counts on which phones, newest first", /Used on\s*Android 13 and newer\s*Name given\s*Newer Maker[^]*Used on\s*Older than Android 13\s*Name given\s*Example Maker/.test(text) && /didn’t check that the old one approved the new one/.test(text), text);
check("only the part that looks like a version is in the line under the name", /^Version 2\.0-beta3 · Android app$/m.test(text) && /Version\s*v2\.0-beta3 \(77\)/.test(text), text);
check("data the signature doesn't cover is mentioned", /The signature doesn’t cover all of this file\./.test(text), text);
await choose(pf, "old"); text = await words(pf);
check("signed only the oldest way: Android 11 won't install it", /Android 11 or newer won’t install this app/.test(text), text);
await choose(pf, "changed");
check("one changed byte: red badge", String(await badge()) === "Changed after signing," + RED, await badge());
check("one changed byte: the page says to get a new copy", /was changed after it was signed\. Don’t (install|run) it\./.test(await words(pf)));
await choose(pf, "unsigned");
check("not signed: gray badge", String(await badge()) === "Not signed," + GRAY, await badge());
await choose(pf, "rude");
check("markup inside a file is shown as text", await pf.evaluate(() => { const d = document.getElementById("dataView"); return d.innerText.includes("<img src=x onerror=alert(1)>") && !d.querySelector('img[src="x"], b:not(.fx-ask b)'); }));
await choose(pf, "broken");
check("a file that can't be read gets one sentence", await pf.evaluate(() => document.querySelectorAll("#dataView p").length === 1 && /^This isn’t (an Android app|a Windows program), or the file was cut short\.$/.test(document.querySelector("#dataView p").textContent)));
check("no page ever calls a file safe", !/\b(safe|trusted|secure|verified)\b/i.test(seen));

// -- a new file, or Clear, replaces one that is still being read
await pf.evaluate(() => { document.getElementById("btnClear").click(); });
await pf.setInputFiles("#fileInput", file("signed"));
await pf.evaluate(() => { document.getElementById("btnClear").click(); });
await pf.waitForTimeout(300);
check("Clear during reading leaves the start page", await pf.evaluate(() => document.getElementById("dataView").hidden && !document.querySelector("#badge")));

// -- Clear works while a small file unpacks to a big one, and the work stops there
const pSlow = await browser.newContext().then((c) => c.newPage());
hook(pSlow);
await pSlow.addInitScript(() => { window.reads = 0; const r = ReadableStreamDefaultReader.prototype, read = r.read; r.read = function () { window.reads++; return read.call(this); }; });
await pSlow.goto(`http://localhost:${PORT}/`, { waitUntil: "load" });
await pSlow.setInputFiles("#fileInput", file("slow"));
await pSlow.waitForSelector("#badge");
await pSlow.waitForTimeout(100);
const reads = [await pSlow.evaluate(() => { document.getElementById("btnClear").click(); return window.reads; })];
await pSlow.waitForTimeout(500);
reads.push(await pSlow.evaluate(() => window.reads));
check("Clear stops the work on a file that unpacks to 400 MB", reads[0] > 10 && reads[0] < 3000 && reads[1] <= reads[0] + 5, reads);
await pSlow.context().close();

// -- the example, from the keyboard alone
await pf.focus("#btnExample");
await pf.keyboard.press("Enter");
const example = await words(pf);
for (const want of EXAMPLE) check("the example shows " + want, want.test(example), example);
check("the example has a gray badge", String(await badge()) === "Unchanged since signed," + GRAY, await badge());
check("the example takes the keyboard with it", await pf.evaluate(() => document.activeElement.id === "dataView"));
// -- the rest of the page from the keyboard: menu, header buttons, and the offer for another viewer's file
const focused = () => pf.evaluate(() => document.activeElement.id || document.activeElement.textContent.trim());
await pf.keyboard.press("Control+Home");
for (let i = 0; i < 20 && (await focused()) !== "btnMenu"; i++) await pf.keyboard.press("Shift+Tab");
check("Shift+Tab reaches the menu button", (await focused()) === "btnMenu", await focused());
await pf.waitForTimeout(3300);
check("the header stays while the keyboard is in it", await pf.evaluate(() => !document.body.classList.contains("hdr-hidden")));
await pf.keyboard.press("Enter");
check("Enter opens the menu and moves into it", (await focused()) === "Home", await focused());
const names = await pf.evaluate(() => [...document.querySelectorAll("#navPanel nav a")].map((a) => a.textContent.trim()));
check("the menu lists this viewer and its new sisters, in order", names.length === 19 && String(names.slice(1)) === String(names.slice(1).sort((a, b) => a.toLowerCase() < b.toLowerCase() ? -1 : 1)) && names.includes("APK") && names.includes("DMG") && names.includes("EXE"), names);
let out = "";
for (let i = 0; i < 25; i++) { await pf.keyboard.press("Tab"); if (await pf.evaluate(() => document.activeElement !== document.body && !document.getElementById("navPanel").contains(document.activeElement))) out = await focused(); }
check("Tab stays in the open menu", !out, out);
await pf.keyboard.press("Escape");
check("Escape closes the menu and goes back to its button", (await focused()) === "btnMenu" && await pf.evaluate(() => !document.body.classList.contains("nav-open")), await focused());
let into = "", skip = false;                                // at once, while the menu still slides away, and once around the page
for (const key of ["Shift+Tab", "Tab"]) for (let i = 0; i < 20; i++) {
  await pf.keyboard.press(key);
  if (await pf.evaluate(() => document.getElementById("navPanel").contains(document.activeElement))) into = key + " to " + await focused();
  skip ||= await focused() === "Skip to content";
}
check("a closed menu can't be tabbed into", !into, into);
check("Tab reaches the link to the content", skip);
await pf.setInputFiles("#fileInput", { name: "letter.docx", mimeType: "", buffer: Buffer.from("x") });
check("another viewer's file gets an offer to open it there", /docx-viewer\.us/.test(await pf.textContent("#routeGo")) && (await focused()) === "routeGo");
await pf.keyboard.press("Escape");
await pf.setInputFiles("#fileInput", { name: "notes.xyz", mimeType: "", buffer: Buffer.from("x") });
check("an unknown kind of file gets a short message", /isn’t an (APK|EXE or DLL) file/.test(await pf.textContent("#toast")), await pf.textContent("#toast"));
await pf.context().close();

// -- nothing wider than the screen, in either color, on a phone, a small tablet, and a desktop
for (const [width, colorScheme] of [[320, "light"], [390, "light"], [390, "dark"], [767, "light"], [1240, "dark"]]) {
  const p = await browser.newContext({ viewport: { width, height: 800 }, colorScheme }).then((c) => c.newPage());
  hook(p);
  const fits = async (what) => {
    const d = await p.evaluate(() => [document.documentElement.scrollWidth, innerWidth]);
    check(`${what} fits at ${width} px, ${colorScheme}`, d[0] <= d[1], d);
  };
  await p.goto(`http://localhost:${PORT}/`, { waitUntil: "load" });
  await fits("the start page");
  for (const name of ["signed", "changed", "rude", "broken"]) { await choose(p, name); await fits(name); }
  for (const box of await p.$$("details")) await box.evaluate((d) => { d.open = true; });
  await p.goto(`http://localhost:${PORT}/no-such-page`, { waitUntil: "load" });
  check(`the 404 page is shown at ${width} px`, /404|not found/i.test(await p.textContent("body")));
  await fits("the 404 page");
  await p.context().close();
}

// -- text is readable: at least 4.5 to 1 against what is behind it, light and dark
for (const colorScheme of ["light", "dark"]) {
  const p = await browser.newContext({ colorScheme }).then((c) => c.newPage());
  hook(p);
  await p.goto(`http://localhost:${PORT}/`, { waitUntil: "load" });
  for (const name of ["", "signed", "changed"]) {
    if (name) await choose(p, name);
    const low = await p.evaluate(() => {
      const paint = document.createElement("canvas").getContext("2d", { willReadFrequently: true });
      const over = (list) => { paint.clearRect(0, 0, 1, 1); for (const c of list) { paint.fillStyle = c; paint.fillRect(0, 0, 1, 1); } return [...paint.getImageData(0, 0, 1, 1).data].slice(0, 3); };
      const light = (rgb) => { const [r, g, b] = rgb.map((v) => { v /= 255; return v <= .04045 ? v / 12.92 : ((v + .055) / 1.055) ** 2.4; }); return .2126 * r + .7152 * g + .0722 * b; };
      const bad = [];
      for (const n of document.querySelectorAll("main *, footer *")) {
        if (![...n.childNodes].some((t) => t.nodeType === 3 && t.data.trim()) || !n.checkVisibility()) continue;
        const back = [];
        for (let x = n; x; x = x.parentElement) back.unshift(getComputedStyle(x).backgroundColor);
        const a = light(over(back)), b = light(over([...back, getComputedStyle(n).color]));
        const ratio = (Math.max(a, b) + .05) / (Math.min(a, b) + .05);
        if (ratio < 4.5) bad.push(n.textContent.slice(0, 40) + " " + ratio.toFixed(2));
      }
      return bad;
    });
    check(`readable text, ${colorScheme}, ${name || "start page"}`, low.length === 0, low.join("; "));
  }
  await p.context().close();
}

// -- nothing from a file leaves the browser. Every request so far, over every page and file
// above, was a plain GET for one of this site's own files or the page counter's script.
const own = (u) => u.startsWith(`http://localhost:${PORT}/`) || u.startsWith("file://") || /^(data|blob):/.test(u) || u === "https://plausible.tgwab.us/js/script.manual.js";
const strays = asked.filter((r) => r.method !== "GET" || r.body || !own(r.url));
check("no request carries file data", asked.length > 50 && strays.length === 0, JSON.stringify(strays[0]));
// the check above can fail: a page that tries to send a file is caught, and is also refused by the policy
const pBad = await browser.newContext().then((c) => c.newPage()), before = errs.length;
hook(pBad);
await pBad.goto(`http://localhost:${PORT}/`, { waitUntil: "load" });
asked.length = 0;
const refused = await pBad.evaluate(() => fetch("/upload", { method: "POST", body: "bytes" }).then(() => false, () => true));
await pBad.evaluate(() => fetch("https://plausible.tgwab.us/api/event", { method: "POST", body: "bytes" }).catch(() => {}));
check("control: sending to this site is refused, and any send is seen", refused && asked.some((r) => r.method === "POST"));
check("control: a refused request is reported", errs.slice(before).some((e) => /Content Security Policy/.test(e)));
errs.length = before;
await pBad.context().close();

// -- footer year: comes from the visitor's clock, so set that clock to a later year
const pYear = await browser.newContext().then((c) => c.newPage());
hook(pYear);
await pYear.clock.setFixedTime(new Date("2031-06-15T12:00:00Z"));
await pYear.goto(`http://localhost:${PORT}/`, { waitUntil: "load", timeout: 30000 });
const footerYear = await pYear.evaluate(() => document.getElementById("footer-year").textContent);
check("footer shows the current year", footerYear === "2031", footerYear);
await pYear.context().close();

// -- fresh context with dark system scheme: must default dark
const ctx2 = await browser.newContext({ colorScheme: "dark" });
const p2 = await ctx2.newPage();
hook(p2);
await p2.goto(`http://localhost:${PORT}/`, { waitUntil: "load", timeout: 30000 });
check("system-dark default (#0d1117)", await p2.evaluate(() => document.getElementById("bgPicker").value) === "#0d1117");
await ctx2.close();

// -- static assertions
const sz = (p) => (existsSync(join(ROOT, p)) ? statSync(join(ROOT, p)).size : 0);
check("fonts present", sz("fonts/JetBrainsMono-Bold.subset.woff2") > 10000 && sz("fonts/JetBrainsMono-ExtraBold.subset.woff2") > 10000 && sz("fonts/OFL.txt") > 0);
check("favicon.ico present", sz("favicon.ico") > 1000);
check("site.webmanifest valid", (() => { try { return !!JSON.parse(readFileSync(join(ROOT, "site.webmanifest"), "utf8")).name; } catch (e) { return false; } })());
check("llms/ads/security.txt present", sz("llms.txt") > 0 && sz("ads.txt") > 0 && sz(".well-known/security.txt") > 0);
const csp = H["Content-Security-Policy"];
check("CSP connects only to the page counter", /connect-src https:\/\/plausible\.tgwab\.us(;|$)/.test(csp));
check("CSP allows self fonts + manifest", /font-src[^;]*'self'/.test(csp) && /manifest-src 'self'/.test(csp));
const idx = readFileSync(join(ROOT, "index.html"), "utf8");
check("head links (manifest + favicon.ico)", idx.includes('rel="manifest"') && idx.includes("/favicon.ico"));

// External-resource network noise (analytics offline) is allowed; CSP
// violations always fail. They are matched first, because Chromium prints the
// whole policy in the message, and the policy names the Plausible host.
const CSP = /Content Security Policy/i;
const ALLOW = [/plausible/i, /net::ERR/i, /Failed to load resource/i];
const real = errs.filter((e) => CSP.test(e) || !ALLOW.some((re) => re.test(e)));
check("no unexpected console/CSP errors", real.length === 0, real[0]);

// -- what the analytics server gets: never a file name, a link in a file, or a private referrer
await checkPageView({ browser, check, root: ROOT, port: PORT, sample: "page-view-sample.apk", linked: false });

await browser.close();
server.close();

let failed = 0;
for (const [name, ok, detail] of results) {
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${!ok && detail ? "  — " + String(detail).slice(0, 160) : ""}`);
  if (!ok) failed++;
}
console.log(`\n${results.length - failed}/${results.length} checks passed`);
process.exit(failed ? 1 : 0);
