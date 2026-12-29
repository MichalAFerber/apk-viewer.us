// Apps built so that Android would read them one way and a careless reader another: to hide a
// permission, to borrow someone's signature, or to look unchanged. Each must be refused, called
// changed, or read the way Android reads it. Every test here failed on an earlier version.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import { person, fingerprint } from "./der.mjs";
import { ASKS, app, el, manifest, ref, signBlock, signV1, table, xml, zip } from "./build-apk.mjs";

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
  const a = await open(pack(el("manifest", { "-package@0x01010003": "a.b", "-split@0x01010024": "config.xhdpi" }, CAMERA)));
  assert.deepEqual([a.id, a.piece, a.permissions.length], ["a.b", "config.xhdpi", 1], "a number on them changes nothing");
  await damaged(pack(el("manifest", [["-package", "a.b"], ["-package", "c.d"]])), "two packages");
  await damaged(pack(el("manifest", { ...base, "-split": { type: 3, value: "config.en", raw: "" } }, CAMERA)), "a split with two texts");
  await damaged(pack(el("manifest", {}, CAMERA)), "no package");
  await damaged(pack(manifest({}, el("uses-permission", [["name", "a.permission.X"], ["name", "android.permission.CAMERA"]]))), "two names");
  await damaged(pack(manifest({}, el("uses-permission"))), "a permission without a name");
  // Android looks for numbers in rising order, so it would miss the limit written here
  await damaged(pack(manifest({}, el("uses-permission", [["name", "android.permission.CAMERA"], ["-x@0x01010600", 1], ["maxSdkVersion", 28]])), { unsorted: true }), "out of order");
});
test("a limit to older phones that Android doesn't take as one", async () => {
  for (const x of [0, 99, 28.5, { type: 3, value: "28" }, { type: 0x10, value: -1 }]) assert.deepEqual(await limits({ maxSdkVersion: x }), [{ name: "android.permission.CAMERA", maxSdk: null }], JSON.stringify(x));
  assert.equal((await limits({ maxSdkVersion: 22 }, { maxSdkVersion: 33 }))[0].maxSdk, 33, "each line counts by itself");
  assert.equal((await limits({ maxSdkVersion: 33 }, { maxSdkVersion: 22 }))[0].maxSdk, 33);
  assert.equal((await limits({}, { maxSdkVersion: 22 }))[0].maxSdk, null);
});
test("a manifest with more than 5,000 numbered names is read to the end", async () => {
  const many = Array.from({ length: 5001 }, (_, i) => ["j@" + (0x02000000 + i), 1]);
  const a = await open(pack(el("manifest", [["-package", "a.b"], ...many], CAMERA), { blank: true }));
  assert.deepEqual(a.permissions, [{ name: "android.permission.CAMERA", maxSdk: null }]);
});
test("a name only odd phones would show, and a second resource table", async () => {
  const name = async (...copies) => (await open(zip([["AndroidManifest.xml", xml(manifest({}, el("application", { label: ref(0x7f010000) })))], ["resources.arsc", table([["string", copies]])]]))).name;
  const good = { values: ["Good"] };
  assert.equal(await name(good, { sdk: 10000, values: ["Fake"] }), "Good", "an Android that doesn't exist");
  for (const [what, set] of [["a country", [[4, 200]]], ["a car", [[29, 3]]], ["a wide screen", [[33, 9]]], ["a small screen", [[28, 1]]]]) assert.equal(await name(good, { sdk: 26, set, values: ["Fake"] }), "Good", what);
  assert.equal(await name({ sdk: 21, values: ["Fake"] }, { density: 480, values: ["Good"] }), "Good", "Android goes by the screen before the version");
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
  assert.equal(await lie("resources.arsc", { size: 5 }), "changed", "not packed");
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
