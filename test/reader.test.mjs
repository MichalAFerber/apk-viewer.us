// Reads apps built by build-apk.mjs: what each app says, who signed it, and whether it
// changed. Then damaged and hostile files, which must end in an answer or one sentence.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import zlib from "node:zlib";
import { person, fingerprint } from "./der.mjs";
import { LEAF, app, el, manifest, png, ref, signBlock, signV1, table, xml, zip } from "./build-apk.mjs";

for (const f of ["sign-core.js", "apk-core.js"]) vm.runInThisContext(fs.readFileSync(new URL("../" + f, import.meta.url), "utf8"), { filename: f });
const { APKCORE } = globalThis;
const open = (b) => APKCORE.open(new Blob([b]));
const check = async (b) => APKCORE.signature(await open(b), () => {});
const rsa = person("Example Maker"), ec = person("Second Maker", { type: "ec" }), dsa = person("Old Maker", { type: "dsa" });
const plain = zip(app()), v2 = signBlock(plain, [["v2", rsa]]);
const flip = (b, at) => { const c = Buffer.from(b); c[at] ^= 1; return c; };
const picture = (icon) => { const at = icon.indexOf(","); return icon.includes("base64") ? Buffer.from(icon.slice(at + 1), "base64").toString("latin1") : decodeURIComponent(icon.slice(at + 1)); };
const only = (tree, opts) => zip([["AndroidManifest.xml", xml(tree, opts)]]);
// What the page would show: a state, or a sentence. An error with no sentence gets a general one.
async function calm(b) {
  let a;
  try { a = await open(b); } catch { return "refused"; }
  try { return (await APKCORE.signature(a, () => {})).state; } catch { return "unchecked"; }
}

test("reads what an app says about itself", async () => {
  for (const opts of [{}, { wide: true }, { blank: true }]) {            // `blank`: no attribute names, only Android's numbers
    const a = await open(zip(app({ opts })));
    assert.deepEqual([a.name, a.id, a.version, a.minSdk, a.piece, a.pieces], ["Test App 🌱", "example.test.app", "1.2.3", 26, "", false], JSON.stringify(opts));
    assert.deepEqual(a.permissions.map((p) => p.name), ["CAMERA", "POST_NOTIFICATIONS", "INTERNET"].map((x) => "android.permission." + x));
    assert.equal(a.files, 7);
    assert.match(a.icon, /^data:image\/svg\+xml/);
    assert.ok(picture(a.icon).includes(LEAF));
  }
});
test("a PNG icon, a dangerous one, and a fake one", async () => {
  const icon = async (files) => (await open(zip(files))).icon;
  const tree = manifest({}, el("application", { icon: ref(0x7f020000) }));
  const files = (pic) => [["AndroidManifest.xml", xml(tree)], ["resources.arsc", table([["string", [{ values: ["x"] }]], ["drawable", [{ density: 160, values: ["res/i.png"] }]]])], ["res/i.png", pic]];
  assert.match(picture(await icon(files(png()))), /^\x89PNG|href="data:image\/png/);
  assert.equal(await icon(files(png(60000, 60000))), "", "a picture that unpacks to gigabytes is not shown");
  assert.equal(await icon(files(Buffer.from("<svg onload=alert(1)>"))), "");
});
test("a piece of a split app, and a main part that needs the others", async () => {
  assert.equal((await open(only(el("manifest", { "-package": "a.b", "-split": "config.xhdpi" })))).piece, "config.xhdpi");
  assert.equal((await open(only(manifest({ isSplitRequired: true })))).pieces, true);
});
test("permissions limited to older phones, a test-version requirement, and no requirement", async () => {
  const a = await open(only(el("manifest", { "-package": "a.b" }, el("uses-sdk", { minSdkVersion: "Baklava" }), el("uses-permission", { name: "android.permission.CAMERA", maxSdkVersion: 28 }))));
  assert.deepEqual(a.permissions, [{ name: "android.permission.CAMERA", maxSdk: 28 }]);
  assert.equal(a.minSdk, "Baklava");
  assert.equal((await open(only(el("manifest", { "-package": "a.b" })))).minSdk, 1);
});

test("signed and unchanged, in every scheme", async () => {
  const cases = [
    ["v1 RSA", zip(signV1(app(), rsa)), ["v1"], [rsa]], ["v1 EC", zip(signV1(app(), ec)), ["v1"], [ec]], ["v1 DSA", zip(signV1(app(), dsa)), ["v1"], [dsa]],
    ["v1 MD5 and SHA-1", zip(signV1(app(), rsa, { h: "md5", listHash: "sha1" })), ["v1"], [rsa]], ["v1 SHA-512", zip(signV1(app(), rsa, { h: "sha512" })), ["v1"], [rsa]],
    ["v2 RSA", v2, ["v2"], [rsa]], ["v2 EC", signBlock(plain, [["v2", ec]]), ["v2"], [ec]], ["v2 DSA", signBlock(plain, [["v2", dsa]]), ["v2"], [dsa]],
    ["v2 SHA-512", signBlock(plain, [["v2", rsa, { how: "rsa512" }]]), ["v2"], [rsa]],
    ["v2 and v3", signBlock(plain, [["v2", rsa], ["v3", rsa]]), ["v2", "v3"], [rsa]],
    ["a replaced key", signBlock(plain, [["v2", rsa], ["v3", rsa], ["v3.1", ec]]), ["v2", "v3", "v3.1"], [rsa, ec]],
    ["v1, v2, and v3", signBlock(zip(signV1(app(), rsa, { says: "X-Android-APK-Signed: 2, 3\r\n" })), [["v2", rsa], ["v3", rsa]]), ["v2", "v3"], [rsa]],
    ["over 1 MB", signBlock(zip(app({ more: [["big", Buffer.alloc(3 << 20, 7), { store: true }]] })), [["v2", rsa]]), ["v2"], [rsa]],
  ];
  for (const [what, b, schemes, who] of cases) {
    const s = await check(b);
    assert.deepEqual([s.state, s.loose, s.schemes], ["unchanged", false, schemes], what);
    assert.deepEqual(s.signers.map((x) => x.fingerprint).sort(), who.map(fingerprint).sort(), what);
  }
  assert.equal((await check(v2)).signers[0].name, "Example Maker");
});
test("not signed", async () => assert.equal((await check(plain)).state, "unsigned"));

test("one changed byte shows as changed", async () => {
  assert.equal((await check(flip(v2, v2.indexOf("classes.dex") + 14))).state, "changed");
  // every byte the v2 signature covers
  const block = v2.indexOf("APK Sig Block 42"), dir = v2.readUInt32LE(v2.length - 6), first = Number(v2.readBigUInt64LE(block - 8)) + 8;
  const start = dir - first, seen = {};
  for (let i = 0; i < start; i += 13) { const r = await calm(flip(v2, i)); seen[r] = (seen[r] || 0) + 1; }
  for (let i = dir; i < v2.length; i += 7) { const r = await calm(flip(v2, i)); seen[r] = (seen[r] || 0) + 1; }
  assert.ok(seen.changed > 100 && !seen.unchanged && !seen.unsigned, JSON.stringify(seen));
});
test("v1: a changed, added, removed, or doubled file shows as changed", async () => {
  const signed = signV1(app(), rsa);
  const swap = (name, data) => zip(signed.map(([n, d, o]) => [n, n === name ? data : d, o]));
  assert.equal((await check(swap("classes.dex", Buffer.from("not really cod3")))).state, "changed");
  assert.equal((await check(zip([...signed, ["classes2.dex", Buffer.from("extra")]]))).state, "changed");
  assert.equal((await check(zip(signed.filter(([n]) => n !== "classes.dex")))).state, "changed");
  assert.equal((await check(zip(signed.filter(([n]) => n !== "META-INF/CERT.SF")))).state, "changed");
  assert.notEqual(await calm(zip([...signed, ["classes.dex", Buffer.from("extra")]])), "unchanged");
  assert.notEqual(await calm(zip([...signed, signed[5]])), "unchanged", "the same file twice");
  const b = zip(signed), at = b.indexOf("classes.dex");
  assert.equal((await check(flip(b, at))).state, "changed", "its two names differ");
  const loose = await check(zip([...signed, ["META-INF/channel", Buffer.from("store 12")]]));
  assert.deepEqual([loose.state, loose.loose], ["unchanged", true], "v1 does not cover this folder");
});
test("a newer signature that was cut out is noticed", async () => {
  const cut = zip(signV1(app(), rsa, { says: "X-Android-APK-Signed: 2\r\n" }));
  assert.equal((await check(cut)).state, "changed");
  assert.equal((await check(signBlock(plain, [["v2", rsa, { stripped: true }]]))).state, "changed", "v2 says there was a v3");
});
test("unknown extra data beside a signature is mentioned", async () => {
  const s = await check(signBlock(plain, [["v2", rsa]], [[0x71777777, Buffer.from("channel")]]));
  assert.deepEqual([s.state, s.loose], ["unchanged", true]);
});
test("a different key over the same certificate shows as changed", async () => {
  const fake = { ...rsa, sign: ec.sign.bind(null) };
  const s = await check(signBlock(plain, [["v2", fake]]));
  assert.notEqual(s.state, "unchanged");
  assert.notEqual((await check(signBlock(plain, [["v2", { ...ec, cert: rsa.cert }]]))).state, "unchanged", "the key and the certificate must match");
  assert.equal((await check(zip(signV1(app(), fake)))).state, "changed", "v1");
  assert.equal((await check(signBlock(plain, [["v3", rsa, { outside: 30 }]]))).state, "changed", "v3 says twice which Androids it is for");
});

test("text that tries to hide or hurt is cleaned", async () => {
  const a = await open(only(manifest({ versionName: "1.0\u202egpj.\u0001\n2" }, el("application", { label: "a\u200bb\u2066<img src=x onerror=alert(1)>" + "x".repeat(9000) }))));
  assert.doesNotMatch(a.name + a.version, /[\p{Cc}\u200b-\u200f\u202a-\u202e\u2066-\u2069]/u);
  assert.ok(a.name.length <= 300 && a.name.includes("<img"), "kept as plain text");
  assert.equal((await open(only(manifest({ versionName: "a\ud83d" }), { wide: true }))).version.isWellFormed(), true, "half a letter");
});
test("not an app", async () => {
  for (const [what, b] of [["empty", ""], ["text", "hello ".repeat(99)], ["a ZIP that is not an app", zip([["a.txt", Buffer.from("a")]])], ["no files", zip([])], ["cut short", plain.subarray(0, plain.length - 30)]])
    await assert.rejects(open(b), (e) => /^[A-Z].*\.$/.test(e.say), what);
});
test("ZIP bombs stop at the limit", async () => {
  const huge = zlib.deflateRawSync(Buffer.alloc(200 << 20), { level: 9 });
  for (const size of [100, 200 << 20, 0xffffffff]) await assert.rejects(open(zip([["AndroidManifest.xml", Buffer.alloc(9), { packed: huge, size }]])), (e) => !!e.say, "manifest " + size);
  await assert.rejects(open(zip([["AndroidManifest.xml", Buffer.concat([xml(manifest()), Buffer.alloc(5 << 20)])]])), (e) => !!e.say, "a good one with 5 MB behind it");
  const swap = (name, size) => zip(app().map(([n, d, o]) => n === name ? [n, Buffer.alloc(9), { packed: huge, size }] : [n, d, o]));
  await assert.rejects(open(swap("resources.arsc", 200 << 20)), (e) => !!e.say, "the resource table");
  const a = await open(swap("res/icon.xml", 200 << 20));
  assert.deepEqual([a.id, a.icon], ["example.test.app", ""], "the icon costs only the icon");
  // each file under the limit, all of them together over it
  const many = signV1([...app(), ["a", Buffer.alloc(1)]], rsa), z = Array.from({ length: 12 }, (_, i) => ["bomb" + i, Buffer.alloc(1), { packed: huge, size: 200 << 20 }]);
  assert.notEqual(await calm(zip([...many, ...z])), "unchanged");
});
test("structures that lie, overlap, or loop", async () => {
  const lie = (f) => { const b = Buffer.from(plain); f(b); return b; }, end = plain.length - 22;
  await calm(lie((b) => b.writeUInt32LE(0xffffffff, end + 16)));
  await calm(lie((b) => b.writeUInt32LE(0xfffffff0, end + 12)));
  await calm(lie((b) => b.writeUInt16LE(65535, end + 10)));
  await calm(zip(app().map(([n, d, o]) => [n, d, { ...o, at: 0 }])));          // every entry points at the first
  await calm(zip(app().map(([n, d]) => [n, d, { method: 99, store: true }])));
  const names = ["__proto__", "constructor", "toString", "hasOwnProperty"];
  assert.equal((await check(zip(signV1(app({ more: names.map((n) => [n, Buffer.from(n)]) }), rsa)))).state, "unchanged");
  // a name that points at itself, and an icon that contains itself
  const loop = [["AndroidManifest.xml", xml(manifest({}, el("application", { label: ref(0x7f010000), icon: ref(0x7f010001) })))], ["resources.arsc", table([["string", [{ values: [ref(0x7f010000), "res/i.xml"] }]]])],
    ["res/i.xml", xml(el("layer-list", {}, el("item", { drawable: ref(0x7f010001) }), el("item", { drawable: ref(0x7f010001) })))]];
  const a = await open(zip(loop));
  assert.deepEqual([a.name, a.icon], ["", ""]);
  // very deep, and very wide
  let deep = el("a"); for (let i = 0; i < 1000; i++) deep = el("a", {}, deep);
  await calm(only(manifest({}, deep)));
  await calm(only(manifest({}, ...Array.from({ length: 30000 }, () => el("uses-permission", { name: "x" })))));
});
test("a signing block with thousands of signers or lengths that lie", async () => {
  const start = performance.now();
  assert.notEqual(await calm(signBlock(plain, Array.from({ length: 300 }, () => ["v2", ec]))), "unchanged");
  const at = v2.indexOf("APK Sig Block 42") - 8;
  for (const n of [0, 1, 24, 0x7fffffff, 0xffffffff]) { const b = Buffer.from(v2); b.writeUInt32LE(n, at); assert.notEqual(await calm(b), "unchanged"); }
  assert.ok(performance.now() - start < 5000);
});
test("random damage never hangs, crashes, or passes as unchanged by accident", async () => {
  let seed = 7;
  const rnd = (n) => ((seed = (Math.imul(seed, 1103515245) + 12345) >>> 0) >>> 8) % n, seen = {}, slow = [];
  const files = [v2, zip(signV1(app(), rsa)), zip(app({ opts: { wide: true } }).map(([n, d]) => [n, d, { store: true }]))];
  for (let i = 0; i < 1500; i++) {
    let b = Buffer.from(files[i % 3]);
    for (let k = rnd(6) + 1; k; k--) { const at = rnd(b.length - 4); if (rnd(2)) b[at] = rnd(256); else b.writeUInt32LE([0, 0xffffffff, 0x7fffffff, 0x80000000, rnd(b.length)][rnd(5)], at); }
    if (rnd(8) === 0) b = b.subarray(0, rnd(b.length));
    const t = performance.now(), r = await calm(b);
    seen[r] = (seen[r] || 0) + 1;
    if (performance.now() - t > 1000) slow.push(i);
  }
  assert.deepEqual(slow, []);
  assert.ok(seen.refused && seen.changed && seen.unsigned, JSON.stringify(seen));
});

test("a name from a file is shown without the letters that can't be seen", () => {
  const { clean } = globalThis.SIGNCORE;
  assert.equal(clean("Fire\u00adfox\u{e0041}\u{e007f}\u202e\u200b\u3164"), "Firefox");
  assert.equal(clean("\u00ad\u{e0020}"), "");
  assert.equal(clean("Café 👩‍💻 写真"), "Café 👩‍💻 写真");
});
