// Builds Android apps from nothing, for the tests. No file here comes from anyone's real
// app, and none is kept in the repo: each is made when a test needs it.
import { writeFileSync } from "node:fs";
import zlib from "node:zlib";
import { hash, pkcs7 } from "./der.mjs";

const u16 = (...n) => { const b = Buffer.alloc(n.length * 2); n.forEach((x, i) => b.writeUInt16LE(x & 0xffff, i * 2)); return b; };
const u32 = (...n) => { const b = Buffer.alloc(n.length * 4); n.forEach((x, i) => b.writeUInt32LE(x >>> 0, i * 4)); return b; };
const cat = (...b) => Buffer.concat(b.map((x) => Buffer.from(x)));
const pad = (b, n = 4) => cat(b, Buffer.alloc((n - b.length % n) % n));

// ---------- ZIP ----------
// files: [name, bytes, { store, method, packed, size, crc, before, record, flag, extra, beside,
// remark }]; the options let a file lie. `before` is data put in front of an entry, `record`
// writes its sizes again after it, `flag` says so only in front of the file, `extra` and `beside`
// are added fields in front of the file and in the list, `remark` is a comment on it,
// and `end` and `comment` are data around the end record.
export function zip(files, { end = "", comment = "" } = {}) {
  const body = [], dir = [];
  let at = 0;
  for (const [name, data, o = {}] of files) {
    const n = Buffer.from(name), packed = o.packed || (o.store ? data : zlib.deflateRawSync(data)), size = o.size ?? data.length;
    const method = o.method ?? (o.store ? 0 : 8), crc = o.crc ?? zlib.crc32(data);
    const extra = o.extra || "", beside = o.beside || "", remark = o.remark || "", before = Buffer.from(o.before || ""), after = o.record ? cat(u32(0x08074b50, crc, packed.length, size)) : Buffer.alloc(0);
    at += before.length;
    const head = cat(u16(20, o.record ? 0x808 : 0x800, method, 0, 0x5b21), u32(crc, packed.length, size));
    const front = Buffer.from(head);
    if (o.flag) front.writeUInt16LE(0x808, 2);
    body.push(before, u32(0x04034b50), front, u16(n.length, extra.length), n, extra, packed, after);
    dir.push(u32(0x02014b50), u16(20), head, u16(n.length, beside.length, remark.length, 0, 0), u32(0, o.at ?? at), n, beside, remark);
    at += 30 + n.length + extra.length + packed.length + after.length;
  }
  const list = cat(...dir);
  return cat(...body, list, end, u32(0x06054b50), u16(0, 0, files.length, files.length), u32(list.length, at), u16(comment.length), comment);
}
const dirOf = (apk) => apk.readUInt32LE(apk.length - 6);

// ---------- Android's packed XML and resource table ----------
const chunk = (type, head, body) => cat(u16(type, 8 + head.length), u32(8 + head.length + body.length), head, body);
function pool(list, wide, own = () => null) {
  const at = [], data = [];
  let p = 0;
  for (const s of list) {
    const units = Buffer.from(s, "utf16le");
    // Android's own tool writes emoji as two 3-byte halves; so does this
    const bytes = own(s) || cat(...Array.from({ length: s.length }, (_, i) => { const c = s.charCodeAt(i); return c < 128 ? [c] : c < 2048 ? [192 | c >> 6, 128 | c & 63] : [224 | c >> 12, 128 | c >> 6 & 63, 128 | c & 63]; }));
    const len = (n) => n > 127 ? [128 | n >> 8, n & 255] : [n];
    const b = wide ? cat(u16(s.length), units, u16(0)) : cat(len(s.length), len(bytes.length), bytes, [0]);
    at.push(p); data.push(b); p += b.length;
  }
  const off = u32(...at);
  return chunk(1, u32(list.length, 0, wide ? 0 : 256, 28 + off.length, 0), cat(off, pad(cat(...data))));
}
const ID = { label: 0x01010001, icon: 0x01010002, name: 0x01010003, permission: 0x01010006, value: 0x01010024, minSdkVersion: 0x0101020c, versionName: 0x0101021c, targetSdkVersion: 0x01010270, maxSdkVersion: 0x01010271,
  drawable: 0x01010199, isSplitRequired: 0x01010591, viewportWidth: 0x01010402, viewportHeight: 0x01010403, fillColor: 0x01010404, pathData: 0x01010405 };
export const ref = (id) => ({ type: 1, value: id });
export const color = (argb) => ({ type: 0x1c, value: argb });
// el("tag", { name: "text" | number | true | ref() }, ...children). An attribute whose name
// starts with "-" is written without Android's namespace, like package and split, and one that
// starts with "~" under a namespace that doesn't exist. For files that
// lie: a list of pairs instead of an object allows one name twice, "name@number" gives a name any
// number, and { type, value, raw } is written as it is, with a text for `raw`.
export const el = (tag, attrs = {}, ...kids) => ({ tag, attrs, kids });
// `bytes` can write a text its own way, and `front`, `back`, and `size` add parts or a wrong size.
// `second` is another tree behind the first. An element made with { open: true } never ends.
export function xml(root, { blank = false, wide = false, unsorted = false, bytes, front = () => [], back = [], size, second } = {}) {
  const ids = [], walk = (e, f) => { f(e); e.kids.forEach((k) => walk(k, f)); };
  const pairs = (e) => Array.isArray(e.attrs) ? e.attrs : Object.entries(e.attrs), idOf = (k) => k.includes("@") ? Number(k.split("@")[1]) : ID[k];
  for (const r of [root, second]) if (r) walk(r, (e) => pairs(e).forEach(([k]) => { if (idOf(k) && !ids.includes(k)) ids.push(k); }));
  // `blank` writes no attribute names at all, only Android's numbers for them
  const list = ids.map((k) => blank ? "" : k.replace(/^[-~]|@.*/g, "")), str = (s, from = ids.length) => { let i = list.indexOf(s, from); if (i < 0) i = list.push(s) - 1; return i; };
  const NS = str("http://schemas.android.com/apk/res/android"), body = [];
  function write(e) {
    // Android's tools write the numbered ones in order, and its reader counts on that
    const attrs = pairs(e).sort(([a], [b]) => unsorted ? 0 : (idOf(a) || 0) - (idOf(b) || 0)).map(([k, v]) => {
      const own = "-~".includes(k[0]), key = idOf(k) ? ids.indexOf(k) : str(own ? k.slice(1) : k);
      const [type, value, raw] = typeof v === "string" ? [3, str(v), str(v)] : typeof v === "number" ? [Number.isInteger(v) ? 0x10 : 4, Number.isInteger(v) ? v : Buffer.from(Float32Array.of(v).buffer).readUInt32LE(), -1] : v === true ? [0x12, -1, -1] : [v.type, typeof v.value === "string" ? str(v.value) : v.value, v.raw == null ? -1 : str(v.raw)];
      return cat(u32(own ? k[0] === "~" ? -2 : -1 : NS, key, raw), u16(8), [0, type], u32(value));
    });
    body.push(chunk(0x102, u32(1, -1), cat(u32(-1, str(e.tag)), u16(20, 20, attrs.length, 0, 0, 0), ...attrs)));
    e.kids.forEach(write);
    if (!e.open) body.push(chunk(0x103, u32(1, -1), u32(-1, str(e.tag))));
  }
  for (const r of [root, second]) if (r) write(r);
  const map = chunk(0x180, [], u32(...ids.map(idOf))), out = chunk(3, [], cat(pool(list, wide, bytes), map, ...front(pool, list, map), ...body, ...back));
  if (size) out.writeUInt32LE(out.length + size, 4);
  return out;
}
// types: [[type name, [{ lang, density, sdk, night, sparse, values: [string | ref | color | null] }]]]
// Resource numbers come out as 0x7f <type from 1> <place in values>.
// `number` is the package's own number, and `more` adds parts to it.
// `set` in a copy is [[place, byte]] in the record that says which phones the copy is for.
export function table(types, { number = 0x7f, more = [] } = {}) {
  const all = [], str = (s) => { let i = all.indexOf(s); if (i < 0) i = all.push(s) - 1; return i; }, parts = [];
  types.forEach(([, copies], t) => {
    const n = Math.max(...copies.map((c) => c.values.length));
    parts.push(chunk(0x202, cat([t + 1, 0], u16(0), u32(n)), u32(...Array(n).fill(0))));
    for (const c of copies) {
      const config = Buffer.alloc(64);
      config.writeUInt32LE(64); if (c.lang) config.write(c.lang, 8); config.writeUInt16LE(c.density || 0, 14); config.writeUInt16LE(c.sdk || 0, 24); config[29] = c.night ? 0x20 : 0;
      for (const [place, byte] of c.set || []) config[place] = byte;
      const at = [], data = [];
      let p = 0;
      c.values.forEach((v, i) => {
        if (v == null) { if (!c.sparse) at.push(u32(-1)); return; }
        at.push(c.sparse ? u16(i, p / 4) : u32(p));
        const x = typeof v === "string" ? { type: 3, value: str(v) } : v;
        data.push(cat(u16(8, 0), u32(0), u16(8), [0, x.type], u32(x.value))); p += 16;
      });
      const off = cat(...at);
      parts.push(chunk(0x201, cat([t + 1, c.sparse ? 1 : 0], u16(0), u32(at.length, 84 + off.length), config), cat(off, ...data)));
    }
  });
  const names = pool(types.map((t) => t[0]), true), keys = pool(["key"], false), title = Buffer.alloc(256);
  title.write("example", "utf16le");
  const pack = chunk(0x200, cat(u32(number), title, u32(288, types.length, 288 + names.length, 1, 0)), cat(names, keys, ...parts, ...more));
  return chunk(2, u32(1), cat(pool(all, false), pack));
}

// ---------- Signing ----------
const wrap = (s) => { let out = ""; while (s.length > 70) { out += s.slice(0, 70) + "\r\n "; s = s.slice(70); } return out + s + "\r\n"; };
// Scheme v1: returns the files plus the three that sign them.
export function signV1(files, who, { h = "sha256", listHash = h, says = "", bag, block, grown = false, top = false, base = "CERT" } = {}) {
  const key = { sha256: "SHA-256", sha1: "SHA1", sha512: "SHA-512" }[listHash];
  const names = files.filter(([n]) => !n.startsWith("META-INF/"));
  // the wrap is counted in bytes and can fall inside a letter, so work on bytes
  const bytes = (s) => Buffer.from(s, "utf8").toString("latin1");
  const entry = (n, d) => Buffer.from(wrap("Name: " + bytes(n)) + `${key}-Digest: ${hash(listHash, d).toString("base64")}\r\n\r\n`, "latin1");
  const list = cat(Buffer.from("Manifest-Version: 1.0\r\n\r\n"), ...names.map(([n, d]) => entry(n, d)));
  // the second list holds a hash of each entry in the first one
  const main = top ? `${key}-Digest-Manifest-Main-Attributes: ${hash(listHash, Buffer.from("Manifest-Version: 1.0\r\n\r\n")).toString("base64")}\r\n` : "";
  const sf = cat(Buffer.from(`Signature-Version: 1.0\r\n${says}${main}${key}-Digest-Manifest: ${hash(listHash, grown ? Buffer.from("?") : list).toString("base64")}\r\n\r\n`), ...names.map(([n, d]) => entry(n, entry(n, d))));
  return [...files, ["META-INF/MANIFEST.MF", list], [`META-INF/${base}.SF`, sf], [`META-INF/${base}.` + (block || who.type.toUpperCase()), pkcs7(who, h, sf, { bag })]];
}
const lp = (...b) => { const x = cat(...b); return cat(u32(x.length), x); };
const SCHEME = { v2: 0x7109871a, v3: 0xf05368c0, "v3.1": 0x1b93ad61 }, HOW = { verity: [0x0421, "sha256"], rsa: [0x0103, "sha256"], ec: [0x0201, "sha256"], dsa: [0x0301, "sha256"], rsa512: [0x0104, "sha512"] };
// Schemes v2 and later: `blocks` is [[scheme, who, { how, stripped, outside, sdk, notes, also }]];
// `notes` are signed [number, bytes] pairs, `also` lists a kind of hash with no signature made
// from it, `twice` signs that kind too, and `broken` does so badly. `sdk` is the oldest Android
// it is for, or [oldest, newest]. `others` are more signers in the same block, `behind` is data after them, `extra` adds other data beside the blocks, and `first` changes the first size.
export function signBlock(apk, blocks, extra = [], { first = 0 } = {}) {
  const dir = dirOf(apk), end = apk.length - 22, MB = 1 << 20;
  const contents = (h) => {
    const sums = [];
    for (const part of [apk.subarray(0, dir), apk.subarray(dir, end), apk.subarray(end)]) for (let p = 0; p < part.length; p += MB) { const x = part.subarray(p, p + MB); sums.push(hash(h, cat([0xa5], u32(x.length), x))); }
    return hash(h, cat([0x5a], u32(sums.length), ...sums));
  };
  const signer = (scheme, who, o) => {
    const [id, h] = HOW[o.how] || o.how || HOW[who.type], sdk = scheme === "v2" ? [] : u32(...[o.sdk || 28, 0x7fffffff].flat().slice(0, 2));
    const notes = [...(o.stripped ? [[0xbeeff00d, u32(3)]] : []), ...(o.notes || [])].map(([n, v]) => lp(u32(n), v));
    const signed = cat(lp(...(o.also ? [lp(u32(o.also), lp(Buffer.alloc(32)))] : []), lp(u32(id), lp(contents(h)))), lp(lp(who.cert)), sdk, lp(...notes));
    const sig = (n) => { const s = Buffer.from(who.sign(h, signed)); if (o.broken && n === o.also) s[9] ^= 1; return s; };
    return lp(lp(signed), o.outside ? u32(o.outside, 0x7fffffff) : sdk, lp(...(o.twice || o.broken ? [o.also, id] : [id]).map((n) => lp(u32(n), lp(sig(n))))), lp(who.spki));
  };
  const pairs = blocks.map(([scheme, who, o = {}]) => [SCHEME[scheme], cat(lp(signer(scheme, who, o), ...(o.others || []).map((x) => signer(scheme, ...x))), o.behind || "")]).concat(extra).map(([id, v]) => cat(u32(v.length + 4, 0, id), v));
  const body = cat(...pairs), size = u32(body.length + 24, 0), out = cat(apk.subarray(0, dir), u32(body.length + 24 + first, 0), body, size, "APK Sig Block 42", apk.subarray(dir));
  out.writeUInt32LE(dir + body.length + 32, out.length - 6);
  return out;
}

// ---------- One whole app ----------
// A 1 x 1 picture, for a PNG icon.
const crcd = (t, d) => { const b = cat(t, d); return cat(Buffer.from([0, 0, 0, d.length]), b, (() => { const c = Buffer.alloc(4); c.writeUInt32BE(zlib.crc32(b)); return c; })()); };
export const png = (w = 1, h = 1) => { const d = Buffer.alloc(13); d.writeUInt32BE(w); d.writeUInt32BE(h, 4); d.set([8, 2, 0, 0, 0], 8); return cat([137, 80, 78, 71, 13, 10, 26, 10], crcd("IHDR", d), crcd("IDAT", zlib.deflateSync(Buffer.alloc(4, 200))), crcd("IEND", Buffer.alloc(0))); };

export const ASKS = ["CAMERA", "POST_NOTIFICATIONS", "INTERNET"].map((p) => el("uses-permission", { name: "android.permission." + p }));
export const manifest = (extra = {}, ...kids) => el("manifest", { "-package": "example.test.app", versionName: "1.2.3", ...extra }, el("uses-sdk", { minSdkVersion: 26 }), ...kids);
export const LEAF = "M4 20C4 10 10 4 20 4C20 14 14 20 4 20z";
export function app({ name = "Test App 🌱", tree = manifest({}, ...ASKS, el("application", { label: ref(0x7f010000), icon: ref(0x7f020000) })), opts = {}, more = [] } = {}) {
  return [
    ["AndroidManifest.xml", xml(tree, opts)],
    ["resources.arsc", table([
      ["string", [{ lang: "fr", values: ["Nom français"] }, { values: [name] }]],
      ["drawable", [{ density: 160, values: ["res/icon.png", null, null] }, { density: 65534, sdk: 26, sparse: true, values: ["res/icon.xml", color(0xff14532d), "res/leaf.xml"] }]],
    ]), { store: true }],
    ["res/icon.png", png()],
    ["res/icon.xml", xml(el("adaptive-icon", {}, el("background", { drawable: ref(0x7f020001) }), el("foreground", { drawable: ref(0x7f020002) })))],
    ["res/leaf.xml", xml(el("vector", { viewportWidth: 24.0001, viewportHeight: 24.0001 }, el("path", { fillColor: color(0xff86efac), pathData: LEAF })))],
    ["classes.dex", Buffer.from("not really code")],
    ["assets/some-long-folder-name/another-long-folder-name/größe-und-länge-für-den-umbruch.txt", Buffer.from("a long name, to be wrapped")],
    ...more,
  ];
}

// `node test/build-apk.mjs` rewrites the one file page-view.mjs needs on disk. It holds the
// link that test looks for.
if (import.meta.main) {
  const tree = manifest({}, el("application", { label: "https://partner.example/deal?for=jane-roe" }));
  writeFileSync(new URL("fixtures/page-view-sample.apk", import.meta.url), zip([["AndroidManifest.xml", xml(tree)]]));
}
