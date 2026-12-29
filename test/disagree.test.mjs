// Apps built so that Android would read them one way and a careless reader another: to hide a
// permission, to borrow someone's signature, or to look unchanged. Each must be refused, called
// changed, or read the way Android reads it. Every test here failed on an earlier version.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import zlib from "node:zlib";
import { person, fingerprint } from "./der.mjs";
import { ASKS, app, color, el, manifest, ref, signBlock, signV1, table, xml, zip } from "./build-apk.mjs";

for (const f of ["sign-core.js", "apk-core.js"]) vm.runInThisContext(fs.readFileSync(new URL("../" + f, import.meta.url), "utf8"), { filename: f });
const { APKCORE } = globalThis;
const open = (b) => APKCORE.open(new Blob([b]));
const check = async (b) => APKCORE.signature(await open(b), () => {});
const state = async (b) => { try { return (await check(b)).state; } catch { return "unchecked"; } };
const rsa = person("Example Maker"), ec = person("Second Maker", { type: "ec" });
const plain = zip(app()), signed = signV1(app(), rsa);
const u32 = (...n) => { const b = Buffer.alloc(n.length * 4); n.forEach((x, i) => b.writeUInt32LE(x >>> 0, i * 4)); return b; };
const pack = (tree, opts, o) => zip([["AndroidManifest.xml", xml(tree, opts), o]]);
const damaged = (b, what) => assert.rejects(open(b), (e) => /^The part that describes this app is damaged/.test(e.say), what);
const CAMERA = el("uses-permission", { name: "android.permission.CAMERA" }), base = { "-package": "a.b" };
const limits = async (...lines) => (await open(pack(el("manifest", base, ...lines.map((x) => el("uses-permission", { name: "android.permission.CAMERA", ...x })))))).permissions;

test("the manifest: two text tables, or two lists of numbers", async () => {
  // the first table spells a tag wrong, and the second spells it right
  const real = (pool, list) => [pool(list.map((s) => s === "uses-permissioX" ? "uses-permission" : s))];
  await damaged(pack(manifest({}, el("uses-permissioX", { name: "android.permission.CAMERA" })), { front: real }), "two text tables");
  await damaged(pack(manifest({}, CAMERA), { front: (pool, list, map) => [map] }), "two lists of numbers");
});
test("the manifest: letters written the long way", async () => {
  // Android reads C1 B5 as "u", and strict readers don't read it at all
  const long = (word) => (s) => s === word ? Buffer.concat([Buffer.from([0xc1, 0x80 | word.charCodeAt(0) & 63]), Buffer.from(s.slice(1))]) : null;
  await damaged(pack(manifest({}, CAMERA), { bytes: long("uses-permission") }), "a tag");
  await damaged(pack(manifest({}, CAMERA), { bytes: long("android.permission.CAMERA") }), "a permission");
  await damaged(pack(manifest({}, CAMERA), { bytes: (s) => s === "uses-permission" ? Buffer.concat([Buffer.from([0xf5]), Buffer.from(s.slice(1))]) : null }), "a byte that isn't a letter");
  await damaged(pack(manifest({}, CAMERA), { bytes: (s) => s === "uses-permission" ? Buffer.from(s + "s") : null }), "longer than it says");
});
test("the manifest: sizes that disagree, and parts that never end", async () => {
  const m = xml(manifest({}, ...ASKS));
  await damaged(zip([["AndroidManifest.xml", m, { store: true, size: m.length - 200 }]]), "not packed, with two sizes");
  await damaged(zip([["AndroidManifest.xml", m, { size: m.length - 200 }]]), "packed, with two sizes");
  await damaged(pack(manifest({}, CAMERA), { size: -24 }), "says it's shorter than it is");
  await damaged(pack(manifest({}, CAMERA), { back: [Buffer.alloc(8)] }), "data after the end");
  await damaged(pack(manifest({}, { ...el("application"), open: true }, CAMERA)), "an element that never ends");
  await damaged(pack({ ...manifest({}, CAMERA), open: true }), "the outer element never ends");
  await damaged(pack(manifest(), { second: manifest({}, CAMERA) }), "a second app behind the first");
});
test("package and split go by name, and nothing may be said twice", async () => {
  await damaged(pack(el("manifest", { "-package@0x01010600": "a.b" }, CAMERA)), "a package with a number");
  await damaged(pack(el("manifest", [["-package", "a.b"], ["-package", "c.d"]])), "two packages");
  await damaged(pack(el("manifest", { ...base, "-split": { type: 3, value: "config.en", raw: "" } }, CAMERA)), "a split with two texts");
  await damaged(pack(el("manifest", {}, CAMERA)), "no package");
  await damaged(pack(el("manifest", { "-package": { type: 3, value: "a.b" } }, CAMERA)), "a package without its second copy, which Android reads as none");
  await damaged(pack(manifest({}, el("uses-permission", [["name", "a.permission.X"], ["name", "android.permission.CAMERA"]]))), "two names");
  await damaged(pack(manifest({}, el("uses-permission"))), "a permission without a name");
  // Android looks for numbers in rising order, so it would miss the limit written here
  await damaged(pack(manifest({}, el("uses-permission", [["name", "android.permission.CAMERA"], ["-x@0x01010600", 1], ["maxSdkVersion", 28]])), { unsorted: true }), "out of order");
});
test("a limit to older phones that Android doesn't take as one", async () => {
  for (const x of [0, 99, 28.5, { type: 3, value: "28", raw: "28" }, { type: 0x10, value: -1 }]) assert.deepEqual(await limits({ maxSdkVersion: x }), [{ name: "android.permission.CAMERA", maxSdk: null }], JSON.stringify(x));
  assert.equal((await limits({ maxSdkVersion: 22 }, { maxSdkVersion: 33 }))[0].maxSdk, 33, "each line counts by itself");
  assert.equal((await limits({ maxSdkVersion: 33 }, { maxSdkVersion: 22 }))[0].maxSdk, 33);
  assert.equal((await limits({}, { maxSdkVersion: 22 }))[0].maxSdk, null);
});
test("a manifest with more than 5,000 numbered names is read to the end", async () => {
  const many = Array.from({ length: 5001 }, (_, i) => ["j@" + (0x01020000 + i), 1]);
  const a = await open(pack(el("manifest", [["-package", "a.b"], ...many], CAMERA), { blank: true }));
  assert.deepEqual(a.permissions, [{ name: "android.permission.CAMERA", maxSdk: null }]);
});
test("a name only odd phones would show, and a second resource table", async () => {
  const name = async (...copies) => (await open(zip([["AndroidManifest.xml", xml(manifest({}, el("application", { label: ref(0x7f010000) })))], ["resources.arsc", table([["string", copies]])]]))).name;
  const good = { values: ["Good"] }, facts = async (tree, copies) => open(zip([["AndroidManifest.xml", xml(tree)], ["resources.arsc", table([["string", copies]])]])), label = el("application", { label: ref(0x7f010000) });
  // when it isn't the same on every phone, there is none to show
  for (const sdk of [27, 34, 37, 10000]) assert.equal(await name(good, { sdk, values: ["Fake"] }), "", "from Android level " + sdk);
  for (const [what, set] of [["a country", [[4, 200]]], ["a car", [[29, 3]]], ["a wide screen", [[33, 9]]], ["a small screen", [[28, 1]]], ["night", [[29, 0x20]]], ["a sharp screen", [[14, 224]]], ["another script", [[36, 65]]]]) assert.equal(await name(good, { sdk: 26, set, values: ["Fake"] }), "", what);
  // that the two agree is fine, and so is a copy no phone this app runs on would use
  assert.equal(await name(good, { sdk: 34, values: ["Good"] }), "Good");
  assert.equal((await facts(manifest({}, label), [good, { sdk: 26, values: ["Newer"] }])).name, "Newer", "from Android 8 on, which the app needs anyway");
  assert.equal((await facts(el("manifest", base, el("uses-sdk", { minSdkVersion: 25 }), label), [good, { sdk: 26, values: ["Newer"] }])).name, "", "and one version older");
  // the language: what a phone set to U.S. English shows
  const en = { lang: "en", values: ["English"] }, us = { lang: "en", set: [[10, 85], [11, 83]], values: ["American"] }, fr = { lang: "fr", values: ["Bon"] };
  assert.equal(await name(good, fr), "Good");
  assert.equal(await name(good, en, fr), "English");
  assert.equal(await name(good, us, en, { lang: "en", set: [[10, 71], [11, 66]], values: ["British"] }), "American");
  assert.equal(await name(good, { ...us, sdk: 34 }, en), "", "newer phones only");
  assert.equal(await name(en, { set: [[4, 200]], values: ["Fake"] }), "", "one network only, which counts for more than the language");
  assert.equal(await name(fr, { sdk: 34, values: ["Good"] }), "", "none at all on older phones");
  const a = await facts(manifest({ versionName: ref(0x7f010000) }, el("application", { label: ref(0x7f010001) })), [{ values: ["1.0", ref(0x7f010002), "Good"] }, { sdk: 37, values: ["2.0", null, "Fake"] }]);
  assert.deepEqual([a.name, a.version, a.varies], ["", "", ["name", "version"]], "a version, and a name found by way of another");
  await assert.rejects(facts(el("manifest", base, el("uses-sdk", { minSdkVersion: ref(0x7f010000) })), [good]), (e) => /damaged/.test(e.say), "the oldest Android, kept elsewhere");
  const two = app(); two.push(two.find(([n]) => n === "resources.arsc"));
  await assert.rejects(open(zip(two)), (e) => /twice/.test(e.say));
});
test("a name that looks blank is no name", async () => {
  for (const s of ["\u3164", "\u115f\u1160", "\u2800 \u2800", "\u{e0041}"]) assert.equal((await open(pack(manifest({}, el("application", { label: s }))))).name, "", JSON.stringify(s));
});

test("v1: data in front of the app, or between its files", async () => {
  const [first, ...rest] = signed, front = (before) => zip([[first[0], first[1], { before }], ...rest]);
  assert.equal(await state(front("dex\n035\0 this part would run")), "changed", "in front (CVE-2017-13156)");
  const between = (o, all) => check(zip([first, [rest[0][0], rest[0][1], { ...rest[0][2], ...o }], ...rest.slice(1)], all));
  for (const [what, o, all] of [["between two files", { before: "hidden" }], ["before the end record", {}, { end: "hidden" }], ["the comment", {}, { comment: "hidden" }]]) {
    const s = await between(o, all);
    assert.deepEqual([s.state, s.loose], ["unchanged", true], what);
  }
  const s = await check(zip(signed.map(([n, d, o]) => [n, d, { ...o, record: true }])));
  assert.deepEqual([s.state, s.loose], ["unchanged", false], "a file's sizes, written again after it, are not hidden data");
});
test("v1: a file inside another file", async () => {
  const data = Buffer.from("text"), inner = zip([["inner", data, { store: true }]]).subarray(0, 39);
  const files = signV1([["outer", inner, { store: true }], ["inner", data, { store: true, at: 35 }], ...app()], rsa);
  assert.equal(await state(zip(files)), "unchecked");
});
test("more files than the list says", async () => {
  const b = zip([...app(), ["hidden.dex", Buffer.from("x")]]), end = b.length - 22;
  b.writeUInt16LE(7, end + 8); b.writeUInt16LE(7, end + 10);
  await assert.rejects(open(b), (e) => /^This file’s list of contents is damaged/.test(e.say));
});
test("v1: a file taken out together with its line in the list", async () => {
  const cut = (name) => signed.filter(([n]) => n !== name).map(([n, d]) => n !== "META-INF/MANIFEST.MF" ? [n, d] : [n, Buffer.from(d.toString("latin1").split("\r\n\r\n").filter((x) => !x.startsWith("Name: " + name)).join("\r\n\r\n"), "latin1")]);
  assert.equal(await state(zip(cut("classes.dex"))), "changed");
});
test("v1: a list that changed since", async () => {
  // it can have grown for a second signer, so each line is checked, and the top if it was signed
  const see = async (o, top) => { const s = await check(zip(signV1(app(), rsa, { grown: true, ...o }).map(([n, d, x]) => [n, n === "META-INF/MANIFEST.MF" && top ? Buffer.concat([Buffer.from(top), d]) : d, x]))); return [s.state, s.loose]; };
  assert.deepEqual(await see({ top: true }), ["unchanged", false]);
  assert.deepEqual(await see({ top: true }, "Added: 1\r\n"), ["changed", false]);
  assert.deepEqual(await see({}, "Added: 1\r\n"), ["unchanged", true]);
});
test("v1: a file whose name differs by a byte that isn't shown", async () => {
  assert.equal(await state(zip(signed.map(([n, d, o]) => [n === "classes.dex" ? "\ufeffclasses.dex" : n, d, o]))), "changed");
});
test("v1: sizes and checksums that lie", async () => {
  const lie = (name, o) => state(zip(signed.map(([n, d, was]) => [n, d, n === name ? { ...was, ...o } : was])));
  assert.equal(await lie("classes.dex", { size: 5 }), "changed", "packed");
  assert.equal(await lie("classes.dex", { store: true, size: 5 }), "changed", "not packed");
  assert.equal(await lie("classes.dex", { crc: 5 }), "changed", "checksum");
  // the same facts stand once more in front of the file: how it's packed, its checksum, and its sizes
  for (const place of [8, 14, 18, 22]) { const b = zip(signed); b[b.indexOf("classes.dex") - 30 + place] ^= 1; assert.equal(await state(b), "changed", "in front, at " + place); }
  const s = await check(zip([...signed, ["assets/", Buffer.from("not a folder"), { store: true }]]));
  assert.deepEqual([s.state, s.loose], ["unchanged", true], "data in a folder's own entry");
});
test("v1: half a signature is skipped, as Android does", async () => {
  const s = await check(zip([...signed, ["META-INF/OLD.RSA", Buffer.from("left behind")]]));
  assert.deepEqual([s.state, s.loose, s.signers.length], ["unchanged", true, 1]);
  assert.equal(await state(zip([...app(), ["META-INF/OLD.RSA", Buffer.from("left behind")]])), "changed", "and nothing else signs it");
});
test("v1 alone doesn't install on Android 11 when made for it", async () => {
  const tree = (target) => el("manifest", base, el("uses-sdk", { minSdkVersion: 21, targetSdkVersion: target }), CAMERA);
  for (const [target, old] of [[29, false], [30, true], ["Baklava", true]]) {
    const s = await check(zip(signV1(app({ tree: tree(target) }), rsa)));
    assert.deepEqual([s.state, s.old], ["unchanged", old], String(target));
  }
});
test("v1 beside a newer signature is not called checked", async () => {
  const both = (min) => check(signBlock(zip(signV1(app({ tree: el("manifest", base, el("uses-sdk", { minSdkVersion: min })) }), rsa)), [["v2", rsa]]));
  assert.deepEqual((await both(21)).schemes, ["v1 (not checked)", "v2"]);
  assert.deepEqual((await both(24)).schemes, ["v2"], "no phone it runs on looks at v1");
});
test("v1: the work is bounded, and stops when asked", async () => {
  const start = performance.now(), many = Array.from({ length: 60 }, (_, i) => [[`META-INF/S${i}.SF`, Buffer.alloc(8 << 20, "a: b\r\n")], [`META-INF/S${i}.RSA`, signed.at(-1)[1]]]).flat();
  assert.equal(await state(zip([...signed, ...many])), "unchecked");
  assert.ok(performance.now() - start < 4000, "60 signatures");
  // one file of 100 MB: it must be possible to stop while it is being read
  const big = await open(zip(signV1(app({ more: [["big", Buffer.alloc(100 << 20)]] }), rsa)));
  let asked = 0;
  await assert.rejects(APKCORE.signature(big, () => { if (++asked === 60) throw new Error("stop"); }), /stop/);
});

test("a newer signature that was cut out, when only v3 says so", async () => {
  const note = [[0x559f8b02, u32(33)]];
  assert.equal(await state(signBlock(plain, [["v2", rsa], ["v3", rsa, { notes: note }]])), "changed");
  assert.equal(await state(signBlock(plain, [["v2", rsa], ["v3", rsa, { notes: note }], ["v3.1", ec, { sdk: 33 }]])), "unchanged");
});
test("a signing block Android would skip or refuse", async () => {
  assert.equal(await state(signBlock(plain, [["v2", rsa]], [], { first: 8 })), "changed", "two sizes");
  assert.equal(await state(signBlock(plain, [["v2", rsa, { also: 0x0104 }]])), "changed", "a hash that nobody signed for");
  assert.equal(await state(signBlock(plain, [["v2", rsa, { also: 0x0103, twice: true }]])), "changed", "two hashes of one kind");
  assert.equal(await state(signBlock(zip(app(), { end: "hidden" }), [["v2", rsa]])), "unchecked", "data before the end record");
  assert.equal(await state(signBlock(plain, [["v2", rsa, { how: [0x0201, "sha256"] }]])), "changed", "an RSA key under an EC number");
});
test("data hidden in the padding of a signing block", async () => {
  const pad = async (b) => { const s = await check(signBlock(plain, [["v2", rsa]], [[0x42726577, b]])); return [s.state, s.loose]; };
  assert.deepEqual(await pad(Buffer.alloc(4000)), ["unchanged", false]);
  assert.deepEqual(await pad(Buffer.from("not padding")), ["unchanged", true]);
});
test("two signers for two ages of phone, newest first", async () => {
  const s = await check(signBlock(plain, [["v2", rsa], ["v3", rsa], ["v3.1", ec, { sdk: 33 }]]));
  assert.deepEqual(s.signers.map((x) => [x.fingerprint, x.from]), [[fingerprint(ec), 33], [fingerprint(rsa), 28]]);
});

// ---------- Only the form that real build tools write ----------
const SMS = el("uses-permission", { name: "android.permission.READ_SMS" });
const poke = (tree, opts, f) => { const m = xml(tree, opts); f(m); return zip([["AndroidManifest.xml", m]]); };
const TEXTS = 36, places = (m) => m.readUInt32LE(8 + 8);            // where the list of places starts, and how many there are

test("the manifest: a zero inside a text", async () => {
  // Android stops reading at a zero, so to it these are uses-permission and READ_SMS
  for (const wide of [false, true]) {
    await damaged(pack(manifest({}, el("uses-permission\0x", { name: "android.permission.READ_SMS" })), { wide }), "in a tag");
    await damaged(pack(manifest({}, el("uses-permission", { name: "android.permission.READ_SMS\0.x" })), { wide }), "in a permission");
  }
});
test("the manifest: a text table with gaps, overlaps, odd places, or something behind it", async () => {
  for (const wide of [false, true]) {
    await damaged(poke(manifest({}, SMS), { wide }, (m) => m.writeUInt32LE(m.readUInt32LE(TEXTS + 4) + 1, TEXTS + 4)), "an odd place, which Android rounds down");
    await damaged(poke(manifest({}, SMS), { wide }, (m) => m.writeUInt32LE(0, TEXTS + 4 * (places(m) - 1))), "two texts in one place");
    await damaged(poke(manifest({}, SMS), { wide }, (m) => { m[TEXTS + places(m) * 4 - 28 + 28 + (m.readUInt32LE(12) - 28 - places(m) * 4) - 1] = 65; }), "something in the padding");
  }
  await damaged(poke(manifest({}, SMS), {}, (m) => m.writeUInt32LE(1, 8 + 12)), "a style");
  await damaged(poke(manifest({}, SMS), {}, (m) => m.writeUInt32LE(0x101, 8 + 16)), "a flag");
});
test("the manifest: a part or a name of a kind that tools don't write", async () => {
  await damaged(pack(manifest({}, SMS), { front: () => [u32(0x00100104, 28, 1, -1, 0, 8, 0)] }), "loose text");
  await damaged(pack(manifest({}, SMS), { front: () => [u32(0x00080777, 8)] }), "an unknown kind");
  await damaged(pack(manifest({}, el("uses-permission", { "~name@0x01010003": "android.permission.READ_SMS" }))), "a namespace that doesn't exist");
  await damaged(pack(manifest({}, el("uses-permission", { "-name@0x01010003": "android.permission.READ_SMS" }))), "Android's number without Android's namespace");
});
test("the manifest: a permission or an app in the wrong place", async () => {
  // Android looks inside some elements for more of the manifest, and which ones depends on its version
  for (const tag of ["supports-screens", "uses-configuration", "uses-feature", "adopt-permissions", "queries", "application", "x"]) {
    await damaged(pack(manifest({}, el(tag, {}, SMS))), "in " + tag);
    await damaged(pack(manifest({}, el(tag, {}, el("application", { label: "Other" })))), "an app in " + tag);
    await damaged(pack(manifest({}, el(tag, {}, el("uses-sdk", { minSdkVersion: 30 })))), "the versions in " + tag);
  }
  await damaged(pack(manifest({}, el("application", { "-package": "c.d" }))), "a second package");
  await damaged(pack(manifest({}, el("manifest", base))), "a second manifest");
  await damaged(pack(manifest({}, el("uses-permission-sdk-99", { name: "android.permission.READ_SMS" }))), "a kind of request we don't know");
});
test("a permission named in a place we don't know means the list may be incomplete", async () => {
  const says = async (...kids) => (await open(pack(manifest({}, ...kids)))).complete;
  assert.equal(await says(CAMERA, el("application", {}, el("service", { permission: "android.permission.BIND_JOB_SERVICE" }), el("receiver", { "readPermission@0x01010007": "android.permission.DUMP" }))), true, "asked for, or guarding a part of the app");
  assert.equal(await says(el("permission", { name: "android.permission.OWN" })), true, "defined here");
  assert.equal(await says(el("application", {}, el("meta-data", { name: "android.permission.INTERNET.mode" }))), true, "longer than any permission");
  assert.equal(await says(el("ask-for", { name: "android.permission.READ_SMS" })), false, "in an unknown element");
  assert.equal(await says(el("application", {}, el("meta-data", { value: "com.android.voicemail.permission.ADD_VOICEMAIL" }))), false, "in a value");
  assert.equal(await says(el("application", {}, el("meta-data", { "x@0x01010777": "android.permission.health.READ_STEPS" }))), false, "under an unknown number");
  assert.equal(await says(el("application", { "-uses-permission": "x" })), false, "a tag's name, used as another kind of text");
});
test("the resource table can't change what a permission means", async () => {
  const swap = (e) => /^This app can change what its own permissions mean/.test(e.say);
  // a part that gives an attribute a new number, in a package that says it is Android itself
  const alias = u32(0x000c0206, 20, 1, 0x01010777, 0x01010003), types = [["string", [{ values: ["x"] }]]];
  const make = (o) => zip([["AndroidManifest.xml", xml(manifest({}, CAMERA))], ["resources.arsc", table(types, o)]]);
  await assert.rejects(open(make({ number: 1, more: [alias] })), swap, "both");
  await assert.rejects(open(make({ number: 1 })), swap, "Android's own number");
  await assert.rejects(open(make({ more: [alias] })), swap, "a new number for an attribute");
  await assert.rejects(open(make({ more: [u32(0x00080999, 8)] })), (e) => /name and pictures is damaged/.test(e.say), "an unknown part");
  const cut = zip([["AndroidManifest.xml", xml(manifest({}, CAMERA))], ["resources.arsc", table(types).subarray(0, 200)]]);
  await assert.rejects(open(cut), (e) => /name and pictures is damaged/.test(e.say), "cut short");
});
test("powers that aren't permissions", async () => {
  const powers = async (target, app, ...kids) => (await open(zip([["AndroidManifest.xml", xml(el("manifest", base, el("uses-sdk", { targetSdkVersion: target }), el("application", app, ...kids)))], ["resources.arsc", table([["string", [{ values: ["android.permission.BIND_VPN_SERVICE"] }]]])]]))).powers;
  const all = ["BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN", "BIND_NOTIFICATION_LISTENER_SERVICE", "BIND_VPN_SERVICE", "BIND_INPUT_METHOD"];
  assert.deepEqual(await powers(34, {}, ...all.map((p) => el(p === "BIND_DEVICE_ADMIN" ? "receiver" : "service", { permission: "android.permission." + p }))), all);
  assert.deepEqual(await powers(34, { permission: "android.permission.BIND_ACCESSIBILITY_SERVICE" }, el("service")), ["BIND_ACCESSIBILITY_SERVICE"], "from the whole app");
  assert.deepEqual(await powers(34, { permission: "android.permission.BIND_ACCESSIBILITY_SERVICE" }, el("service", { permission: "" })), [], "unless the part says otherwise");
  assert.deepEqual(await powers(34, {}, el("service", { permission: ref(0x7f010000) })), ["BIND_VPN_SERVICE"], "written in the resource table");
  assert.deepEqual(await powers(22, {}, el("receiver", {}, el("meta-data", { name: "android.app.device_admin" }))), ["BIND_DEVICE_ADMIN"], "without a guard, as old phones allowed");
  assert.deepEqual(await powers(34, {}, el("activity", { permission: "android.permission.BIND_VPN_SERVICE" }), el("service", { permission: "android.permission.BIND_JOB_SERVICE" }), el("receiver")), []);
});

test("a guard kept elsewhere counts whichever phone it is for", async () => {
  const VPN = "android.permission.BIND_VPN_SERVICE", see = async (app, guard, ...copies) => { const a = await open(zip([["AndroidManifest.xml", xml(manifest({}, el("application", app, el("service", { permission: guard }))))], ["resources.arsc", table([["string", copies]])]])); return [a.powers, a.complete]; };
  for (const [what, copy] of [["the newest Android", { sdk: 37 }], ["no Android there is", { sdk: 10000 }], ["a language", { lang: "fr" }], ["a watch", { set: [[29, 6]] }], ["a network", { set: [[4, 200]] }], ["night", { night: true }]]) {
    assert.deepEqual(await see({}, ref(0x7f010000), { values: ["a.b.C"] }, { ...copy, values: [VPN] }), [["BIND_VPN_SERVICE"], true], what);
    assert.deepEqual(await see({}, ref(0x7f010000), { values: [VPN] }, { ...copy, values: ["a.b.C"] }), [["BIND_VPN_SERVICE"], true], "the other way around, " + what);
  }
  // Android ignores a guard that differs by phone, and then the one for the whole app counts
  assert.deepEqual(await see({ permission: VPN }, ref(0x7f010000), { values: ["a.b.C"] }), [["BIND_VPN_SERVICE"], true]);
  // what this page can't follow may be anything
  for (const [what, guard] of [["a moving number", { type: 7, value: 0x7f010000 }], ["a moving name", { type: 8, value: 0x7f010000 }], ["a style's value", { type: 2, value: 0x7f010000 }], ["nothing", { type: 1, value: 0 }], ["empty", { type: 0, value: 0 }], ["a missing text", ref(0x7f010009)], ["Android's own", ref(0x01040000)], ["a loop", ref(0x7f010001)]])
    assert.deepEqual(await see({}, guard, { values: ["a.b.C", ref(0x7f010001)] }), [[], false], what);
  const old = await open(pack(manifest({}, el("application", {}, el("receiver", {}, el("meta-data", { name: { type: 7, value: 0x7f010000 } }))))));
  assert.deepEqual([old.powers, old.complete], [[], false], "a device admin the old way, said out of reach");
  assert.deepEqual(await see({ permission: { type: 7, value: 0x7f010000 } }, "a.b.C", { values: [VPN] }), [[], true], "the part has a guard of its own");
});
test("a signature of the kind Android 17 added", async () => {
  const see = async (...x) => { const s = await check(signBlock(plain, ...x)); return [s.state, s.schemes.join()]; }, HYBRID = [0x70e1c89f, u32(4, 0)];
  assert.deepEqual(await see([["v2", rsa], ["v3", rsa]], [HYBRID]), ["unchecked", "v2,v3,v3.2 (not checked)"]);
  assert.deepEqual(await see([["v2", rsa], ["v3", rsa, { sdk: [28, 36] }]], [HYBRID]), ["unchecked", "v2,v3,v3.2 (not checked)"], "the newest phones go by it alone");
  for (const note of [0xbf940529, 0x9f06b79c]) for (const [what, blocks] of [["v3", [["v3", rsa, { notes: [[note, u32(37)]] }]]], ["v3.1", [["v3", rsa, { sdk: [28, 32] }], ["v3.1", rsa, { sdk: 33, notes: [[note, u32(37)]] }]]]])
    assert.equal((await see(blocks))[0], "unchecked", what + " says there was one, and it is gone");
  const b = Buffer.from(signBlock(plain, [["v3", rsa]], [HYBRID])); b[b.indexOf("Test App")] ^= 1;
  assert.equal(await state(b), "changed", "a changed file is still called changed");
});
test("every phone must find exactly one signer", async () => {
  const at = (...blocks) => state(signBlock(plain, blocks));
  assert.equal(await at(["v3.1", ec, { sdk: 33 }]), "changed", "v3.1 without v3");
  assert.equal(await at(["v2", rsa], ["v3", rsa, { sdk: 34 }]), "changed", "nobody for the phones between");
  assert.equal(await at(["v2", rsa], ["v3", rsa, { sdk: [28, 30] }]), "changed", "nobody for newer phones");
  assert.equal(await at(["v3", rsa, { others: [[ec, {}]] }]), "changed", "two for the same phones");
  assert.equal(await at(["v3", rsa, { sdk: [28, 30], others: [[ec, { sdk: 30 }]] }]), "changed", "two for one of them");
  assert.equal(await at(["v3", rsa, { sdk: [28, 30], others: [[ec, { sdk: 31 }]] }]), "unchanged", "one after the other");
  assert.equal(await at(["v3", rsa, { sdk: [24, 32] }], ["v3.1", ec, { sdk: 33 }]), "unchanged", "as Signal does it");
  assert.equal(await at(["v3", rsa, { sdk: [24, 31] }], ["v3.1", ec, { sdk: 33 }]), "changed", "nobody for Android 12L");
});
test("a second signature by the same key that doesn't match", async () => {
  assert.equal(await state(signBlock(plain, [["v2", rsa, { also: 0x0421, twice: true }]])), "unchanged", "as many real apps have");
  assert.equal(await state(signBlock(plain, [["v2", rsa, { also: 0x0421, broken: true }]])), "changed");
  assert.equal(await state(signBlock(plain, [["v2", rsa, { also: 0x0777, broken: true }]])), "unchecked", "of a kind we don't know");
  assert.equal(await state(signBlock(plain, [["v2", rsa, { how: "verity" }]])), "unchecked", "and nothing else");
});
test("the same signing block twice", async () => {
  const both = (who) => {
    const b = signBlock(plain, [["v3.1", who, { sdk: 33 }]]), at = b.indexOf(u32(0x1b93ad61)), block = b.subarray(at + 4, at + b.readUInt32LE(at - 8));
    return state(signBlock(plain, [["v3", rsa], ["v3.1", rsa, { sdk: 33 }]], [[0x1b93ad61, block]]));
  };
  assert.equal(await both(rsa), "unchanged", "an exact copy, as WhatsApp has");
  assert.equal(await both(ec), "unchecked", "two that differ");
});
test("v1: a flag that differs in front of the file", async () => {
  // Android goes by the flag in front, and then looks for the sizes behind the file
  assert.equal(await state(zip(signed.map(([n, d, o]) => [n, d, n === "classes.dex" ? { ...o, flag: true } : o]))), "changed");
  await damaged(zip([["AndroidManifest.xml", xml(manifest({}, CAMERA)), { flag: true }]]), "the manifest itself");
});
test("anything a signature doesn't cover is mentioned", async () => {
  const see = async (b) => { const s = await check(b); return [s.state, s.loose]; }, with1 = (o) => zip(signed.map(([n, d, was]) => [n, d, n === "classes.dex" ? { ...was, ...o } : was]));
  assert.deepEqual(await see(with1({ extra: Buffer.alloc(3000) })), ["unchanged", false], "zeros that line a file up");
  assert.deepEqual(await see(with1({ extra: Buffer.alloc(3000, 65) })), ["unchanged", true], "in front of a file");
  assert.deepEqual(await see(with1({ beside: Buffer.alloc(3000, 65) })), ["unchanged", true], "in the list");
  assert.deepEqual(await see(with1({ remark: "hidden" })), ["unchanged", true], "a comment on a file");
  assert.deepEqual(await see(zip([...signed, ["META-INF/MORE.SF", Buffer.alloc(3000, 65)]])), ["unchanged", true], "a list nobody signed");
  assert.deepEqual(await see(signBlock(plain, [["v2", rsa, { behind: Buffer.alloc(3000, 65) }]])), ["unchanged", true], "behind the signers");
  assert.deepEqual(await see(signBlock(plain, [["v2", rsa]], [[0x504b4453, Buffer.alloc(18000, 65)]])), ["unchanged", false], "the list of building blocks that Android's tools add");
  assert.deepEqual(await see(signBlock(plain, [["v2", rsa]], [[0x504b4453, Buffer.alloc(3 << 20, 65)]])), ["unchanged", true], "and 3 MB under its number");
});
test("a certificate whose own maker says it was changed", async () => {
  const ca = person("Example CA"), ours = person("Example Maker", { issuer: ca }), alter = Buffer.from(ours.cert);
  alter.write("Another Name!", alter.lastIndexOf("Example Maker"));
  const see = (cert) => state(signBlock(plain, [["v2", { ...ours, cert }]]));
  assert.equal(await see(ours.cert), "unchanged");
  assert.equal(await see(alter), "unchanged", "without its maker beside it, there is no telling");
  const v1 = (who, bag) => zip(signV1(app(), who, { bag }));
  assert.deepEqual([await state(v1(ours, [ca.cert])), await state(v1({ ...ours, cert: alter }, [ca.cert]))], ["unchanged", "changed"]);
});
test("an icon's parts cost what it takes to read them", async () => {
  // 4 MB of packed nothing in front of a small drawing, used 60 times over
  const leaf = xml(el("vector", { viewportWidth: 24, viewportHeight: 24 }, el("path", { fillColor: color(-1), pathData: "M1 1L9 9" })));
  const nothing = Buffer.concat([Buffer.alloc(5 * 800000, Buffer.from([0, 0, 0, 255, 255])), zlib.deflateRawSync(leaf)]);
  const tree = manifest({}, el("application", { label: "Icon", icon: "res/a.xml" })), real = globalThis.DecompressionStream;
  let read = 0;
  globalThis.DecompressionStream = class extends real { constructor(x) { super(x); read++; } };
  try {
    const a = await open(zip([["AndroidManifest.xml", xml(tree)], ["res/a.xml", xml(el("layer-list", {}, ...Array.from({ length: 60 }, () => el("item", { drawable: "res/b.xml" }))))], ["res/b.xml", leaf, { packed: nothing }]]));
    assert.deepEqual([a.name, a.icon], ["Icon", ""]);
    assert.ok(read < 15, "unpacked " + read + " times");
  } finally { globalThis.DecompressionStream = real; }
  // and it can be stopped, for a newer file or Clear
  let asked = 0;
  await assert.rejects(APKCORE.open(new Blob([plain]), () => { asked++; throw new Error("stop"); }), (e) => !!asked && !!e);
});
