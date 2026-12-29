/* apk-core: reads an Android app (.apk) without running any of it. No DOM, no libraries,
   no network. sign-core.js must load first.

   The file is treated as hostile. It is read in slices, never whole; every size, count, and
   offset it claims is checked or capped; and the work one file can cause is counted, so a
   file built to loop or to unpack forever is given up on.

   APKCORE.open(file)            -> what the app says about itself
   APKCORE.signature(app, tick)  -> who signed it, and whether it changed since */
(function (root) {
  "use strict";
  var C = root.SIGNCORE, need = C.need, view = C.view, read = C.read, clean = C.clean, same = C.same;
  var MB = 1 << 20;
  var CAP = { directory: 32 * MB, entries: 100000, manifest: 4 * MB, table: 64 * MB, picture: 4 * MB, side: 2048, block: 32 * MB, v1: 16 * MB,
    unpacked: 1536 * MB, text: 4096, elements: 20000, depth: 64, signers: 10, work: 40e6, svg: MB };

  // A sentence the visitor can read. Any other error gets a general one from the page.
  function refuse(sentence){ var e = new Error(sentence); e.say = sentence; throw e; }
  function budget(){
    var left = CAP.work;
    return function (n){ left -= n; need(left > 0, "the file is too tangled to read"); };
  }

  // Unpacks deflated data and hands over each piece. Stops at `cap` bytes, so a ZIP bomb
  // costs the cap and not what it claims.
  async function inflate(blob, cap, each){
    var r = blob.stream().pipeThrough(new DecompressionStream("deflate-raw")).getReader(), total = 0;
    for (;;){
      var x = await r.read();
      if (x.done) return total;
      total += x.value.length;
      if (total > cap){ r.cancel().catch(function (){ /* already failing */ }); need(false, "a part unpacks past the limit"); }
      each(x.value);
    }
  }

  // ---------- ZIP ----------
  async function openZip(blob){
    var not = "This isn’t an Android app, or the file was cut short.";
    if (blob.size < 22) refuse(not);
    if (blob.size >= 4294967295) refuse("This file is over 4 GB, which is more than an APK can be.");
    var n = Math.min(blob.size, 65557), t = await read(blob, blob.size - n, n), d = view(t), at = -1, i;
    for (i = n - 22; i >= 0; i--) if (d.getUint32(i, true) === 0x06054b50 && d.getUint16(i + 20, true) === n - i - 22){ at = i; break; }
    if (at < 0) refuse(not);
    var count = d.getUint16(at + 10, true), size = d.getUint32(at + 12, true), off = d.getUint32(at + 16, true), end = blob.size - n + at;
    if (off + size > end) refuse(not);
    if (size > CAP.directory) refuse("This file’s list of contents is too big for this page to read.");
    var c = await read(blob, off, size), v = view(c), p = 0, k;
    var z = { blob: blob, dir: off, end: end, list: [], byName: new Map(), twice: new Set() };   // a Map: "__proto__" is a legal file name
    for (k = 0; k < count && k < CAP.entries && p + 46 <= size; k++){
      if (v.getUint32(p, true) !== 0x02014b50) refuse(not);
      var nl = v.getUint16(p + 28, true), next = p + 46 + nl + v.getUint16(p + 30, true) + v.getUint16(p + 32, true);
      var e = { name: new TextDecoder().decode(c.subarray(p + 46, p + 46 + nl)), method: v.getUint16(p + 10, true),
        packed: v.getUint32(p + 20, true), size: v.getUint32(p + 24, true), at: v.getUint32(p + 42, true) };
      if (z.byName.has(e.name)) z.twice.add(e.name); else z.byName.set(e.name, e);
      z.list.push(e); p = next;
    }
    return z;
  }
  // Where an entry's bytes are. Android treats any method but "deflate" as "not packed" and
  // then goes by the unpacked size, and some apps lie about the method to fool other readers.
  async function place(z, e){
    var h = view(await read(z.blob, e.at, 30)), named = h.getUint16(26, true);
    need(h.getUint32(0, true) === 0x04034b50, "a part of the file is not where it should be");
    need(new TextDecoder().decode(await read(z.blob, e.at + 30, Math.min(named, z.blob.size - e.at - 30))) === e.name, "a part has two names");
    var from = e.at + 30 + named + h.getUint16(28, true), len = e.method === 8 || e.method === 0 ? e.packed : e.size;
    need(from + len <= z.blob.size, "a part lies outside the file");
    return [from, from + len];
  }
  async function extract(z, name, cap){
    var e = z.byName.get(name);
    if (!e) return null;
    var r = await place(z, e);
    need(r[1] - r[0] <= cap, "a part is too big");
    if (e.method !== 8) return read(z.blob, r[0], r[1] - r[0]);
    var parts = [], n = await inflate(z.blob.slice(r[0], r[1]), cap, function (u){ parts.push(u); });
    var out = new Uint8Array(n), p = 0;
    parts.forEach(function (u){ out.set(u, p); p += u.length; });
    return out;
  }

  // ---------- Android's packed XML and resource table ----------
  // Android writes characters past U+FFFF (emoji) as two 3-byte halves, which is not valid
  // UTF-8, so a plain decoder would garble them.
  function utf8(b){
    var plain = true, i;
    for (i = 0; i + 1 < b.length && plain; i++) if (b[i] === 0xed && b[i + 1] >= 0xa0) plain = false;
    if (plain) return new TextDecoder().decode(b);
    var s = "";
    for (i = 0; i < b.length;){
      if (b[i] === 0xed && b[i + 1] >= 0xa0 && i + 2 < b.length){ s += String.fromCharCode(0xd000 | (b[i + 1] & 63) << 6 | b[i + 2] & 63); i += 3; continue; }
      var j = i + 1;
      while (j < b.length && !(b[j] === 0xed && b[j + 1] >= 0xa0)) j++;
      s += new TextDecoder().decode(b.subarray(i, j)); i = j;
    }
    return s.replace(/[\ud800-\udbff](?![\udc00-\udfff])|(^|[^\ud800-\udbff])[\udc00-\udfff]/g, "$1\ufffd");
  }
  function strings(u, o, spend){
    var d = view(u), head = d.getUint16(o + 2, true), size = d.getUint32(o + 4, true), n = d.getUint32(o + 8, true);
    var wide = !(d.getUint32(o + 16, true) & 256), start = o + d.getUint32(o + 20, true), got = new Map();
    need(o + size <= u.length && head + n * 4 <= size, "bad text table");
    return function (i){
      if (i >= n) return "";
      if (got.has(i)) return got.get(i);
      var p = start + d.getUint32(o + head + i * 4, true), len, s = "";
      if (p + 4 <= u.length){
        if (wide){
          len = d.getUint16(p, true); p += 2;
          if (len & 0x8000){ len = (len & 0x7fff) << 16 | d.getUint16(p, true); p += 2; }
          s = new TextDecoder("utf-16le").decode(u.subarray(p, p + Math.min(len, CAP.text) * 2));
        } else {
          p += u[p] & 128 ? 2 : 1;
          len = u[p++]; if (len & 128) len = (len & 127) << 8 | u[p++];
          s = utf8(u.subarray(p, p + Math.min(len, CAP.text * 4)));
        }
      }
      spend(16 + s.length); got.set(i, s);
      return s;
    };
  }
  // The attributes this page uses, by Android's own number for each. The number wins over
  // the name written in the file: some apps blank the names, or swap them, on purpose.
  var ATTR = { 0x01010001: "label", 0x01010002: "icon", 0x01010003: "name", 0x01010024: "value", 0x01010199: "drawable",
    0x0101020c: "minSdkVersion", 0x0101021c: "versionName", 0x01010271: "maxSdkVersion", 0x01010591: "isSplitRequired", 0x0101064e: "requiredSplitTypes" };
  function xml(u, spend){
    var d = view(u), p = d.getUint16(2, true), text = null, ids = [], top = null, stack = [], count = 0, i;
    while (p + 8 <= u.length){
      var type = d.getUint16(p, true), size = d.getUint32(p + 4, true), end = p + size;
      if (size < 8 || end > u.length) break;
      if (type === 1 && !text) text = strings(u, p, spend);
      else if (type === 0x180 && !ids.length) for (i = p + 8; i + 4 <= end && ids.length < 5000; i += 4) ids.push(d.getUint32(i, true));
      else if (type === 0x102 && text){
        need(++count < CAP.elements && stack.length < CAP.depth, "the app’s description is too big");
        var b = p + d.getUint16(p + 2, true);
        need(b + 20 <= end, "bad element");
        var el = { tag: text(d.getUint32(b + 4, true)), byId: new Map(), byName: new Map(), own: new Map(), kids: [] };
        var q = b + d.getUint16(b + 8, true), step = d.getUint16(b + 10, true), n = d.getUint16(b + 12, true);
        for (i = 0; i < n && step >= 20 && q + 20 <= end; i++, q += step){
          spend(8);
          var name = d.getUint32(q + 4, true), kind = u[q + 15], raw = d.getUint32(q + 8, true), value = d.getUint32(q + 16, true), key = ATTR[ids[name]];
          var a = { type: kind, value: value, text: kind === 3 ? text(value) : raw !== 0xffffffff ? text(raw) : null };
          if (key){ if (!el.byId.has(key)) el.byId.set(key, a); }
          else if (d.getUint32(q, true) === 0xffffffff){ if (!el.own.has(text(name))) el.own.set(text(name), a); }
          else if (!el.byName.has(text(name))) el.byName.set(text(name), a);
        }
        if (stack.length) stack[stack.length - 1].kids.push(el); else if (!top) top = el;
        stack.push(el);
      } else if (type === 0x103) stack.pop();
      p = end;
    }
    need(top, "no elements");
    return top;
  }
  function attr(el, name){ return el ? el.byId.get(name) || el.byName.get(name) || el.own.get(name) || null : null; }

  // A few colors that live in Android itself and not in the app.
  var ANDROID = { 0x0106000b: 0xffffffff, 0x0106000c: 0xff000000, 0x0106000d: 0 };
  function table(u, spend){
    var d = view(u), p = d.getUint16(2, true), text = null, types = new Map(), count = 0;
    while (p + 8 <= u.length){
      var type = d.getUint16(p, true), size = d.getUint32(p + 4, true), end = p + size;
      if (size < 8 || end > u.length) break;
      if (type === 1 && !text) text = strings(u, p, spend);
      else if (type === 0x200 && size >= 12){
        var pack = d.getUint32(p + 8, true), q = p + d.getUint16(p + 2, true);
        while (q + 8 <= end){
          var kind = d.getUint16(q, true), len = d.getUint32(q + 4, true);
          if (len < 8 || q + len > end) break;
          if (kind === 0x201 && len >= 56){
            need(++count < 50000, "too many resources");
            var id = (pack << 24 | u[q + 8] << 16) >>> 0, c = q + 20;     // c: which phones this copy is for
            if (!types.has(id)) types.set(id, []);
            types.get(id).push({ at: q, end: q + len, base: q + d.getUint16(q + 2, true), flags: u[q + 9], n: d.getUint32(q + 12, true), first: q + d.getUint32(q + 16, true),
              lang: u[c + 8] ? String.fromCharCode(u[c + 8], u[c + 9]) : "", density: d.getUint16(c + 14, true), sdk: d.getUint16(c + 24, true),
              night: d.getUint32(c, true) >= 32 && (u[c + 29] & 0x30) === 0x20 });
          }
          q += len;
        }
      }
      p = end;
    }
    need(text, "no text table");
    function entry(t, i){
      var o = -1, x;
      if (t.flags & 1){                                              // sparse: sorted pairs of number and place
        var lo = 0, hi = Math.min(t.n, t.end - t.base >> 2) - 1;
        while (lo <= hi){ var mid = lo + hi >> 1, at = d.getUint16(t.base + mid * 4, true); if (at === i){ o = d.getUint16(t.base + mid * 4 + 2, true) * 4; break; } if (at < i) lo = mid + 1; else hi = mid - 1; }
      } else if (i < t.n){
        if (t.flags & 2){ if (t.base + i * 2 + 2 <= t.end){ x = d.getUint16(t.base + i * 2, true); if (x !== 0xffff) o = x * 4; } }
        else if (t.base + i * 4 + 4 <= t.end){ x = d.getUint32(t.base + i * 4, true); if (x !== 0xffffffff) o = x; }
      }
      var e = t.first + o;
      if (o < 0 || e + 8 > t.end) return null;
      var flags = d.getUint16(e + 2, true);
      if (flags & 8) return { type: flags >> 8, value: d.getUint32(e + 4, true) };
      if (flags & 1) return null;                                    // a style or a list, not one value
      var w = e + d.getUint16(e, true);
      return w + 8 <= t.end ? { type: u[w + 3], value: d.getUint32(w + 4, true) } : null;
    }
    // The value most phones would use: no special language, light mode, and the sharpest picture.
    return function pick(id, depth){
      if (id in ANDROID) return { type: 0x1c, value: ANDROID[id], text: null };
      var best = null, rank = function (t){ return [t.night ? 0 : 1, t.lang ? t.lang === "en" ? 1 : 0 : 2, t.sdk, t.density]; };
      (types.get((id & 0xffff0000) >>> 0) || []).forEach(function (t){
        spend(4);
        var x = entry(t, id & 0xffff), r = rank(t), i = 0;
        if (!x) return;
        if (best) while (i < 4 && r[i] === best.r[i]) i++;
        if (!best || i < 4 && r[i] > best.r[i]) best = { r: r, x: x };
      });
      if (!best) return null;
      if (best.x.type === 1) return best.x.value && (depth || 0) < 8 ? pick(best.x.value, (depth || 0) + 1) : null;
      best.x.text = best.x.type === 3 ? text(best.x.value) : null;
      return best.x;
    };
  }
  function solve(a, pick){ return a && a.type === 1 ? pick(a.value) : a; }
  function string(a, pick){
    a = solve(a, pick);
    if (!a) return "";
    if (a.type === 0x10 || a.type === 0x11) return String(a.value | 0);
    if (a.type === 4) return String(+number(a).toFixed(4));
    return a.text || "";
  }
  function number(a){
    if (!a) return null;
    if (a.type === 4){ var b = new DataView(new ArrayBuffer(4)); b.setUint32(0, a.value); return b.getFloat32(0) || 0; }
    if (a.type === 5 || a.type === 6) return (a.value & 0xffffff00) / [256, 32768, 8388608, 2147483648][a.value >> 4 & 3];
    return a.type >= 0x10 && a.type < 0x18 ? a.value | 0 : null;
  }

  // ---------- Icon ----------
  // PNG and WebP are passed on as they are. Android's own drawings are rebuilt as SVG from
  // numbers and drawing letters only, and shown in an <img>, where no script can run.
  function isColor(a){ return a && a.type >= 0x1c && a.type <= 0x1f; }
  function paint(a){ var v = a.value >>> 0; return { c: "#" + ("00000" + (v & 0xffffff).toString(16)).slice(-6), o: +((v >>> 24) / 255).toFixed(3) }; }
  function fill(a){ var k = paint(a); return '<rect width="108" height="108" fill="' + k.c + '" fill-opacity="' + k.o + '"/>'; }
  function num(el, name, other){ var n = number(attr(el, name)); return n == null || !isFinite(n) ? other : n; }
  async function drawing(z, pick, a, spend, depth){                  // -> SVG markup on a 108 x 108 square, or ""
    a = solve(a, pick);
    if (!a || depth > 6) return "";
    if (isColor(a)) return fill(a);
    if (a.type !== 3 || !a.text) return "";
    var u = await extract(z, a.text, CAP.picture);
    if (!u) return "";
    spend(20000 + u.length);
    var pic = C.picture(u);
    if (pic) return pic.w <= CAP.side && pic.h <= CAP.side ? '<image width="108" height="108" href="data:' + pic.type + ";base64," + C.base64(u) + '"/>' : "";
    return u[0] === 3 && u[1] === 0 ? shape(z, pick, xml(u, spend), spend, depth) : "";
  }
  async function shape(z, pick, x, spend, depth){
    var out = "", k, i;
    if (x.tag === "adaptive-icon"){
      for (var part of ["background", "foreground"]){
        k = x.kids.find(function (e){ return e.tag === part; });
        if (k) out += attr(k, "drawable") ? await drawing(z, pick, attr(k, "drawable"), spend, depth + 1) : k.kids[0] ? await shape(z, pick, k.kids[0], spend, depth + 1) : "";
      }
      return out && '<svg width="108" height="108" viewBox="18 18 72 72">' + out + "</svg>";   // phones cut the outer edge off
    }
    if (x.tag === "layer-list" || x.tag === "inset" || x.tag === "bitmap"){
      var items = x.tag === "layer-list" ? x.kids.slice(0, 10) : [x];
      for (i = 0; i < items.length; i++){
        var from = attr(items[i], "drawable") || attr(items[i], "src");
        k = from ? await drawing(z, pick, from, spend, depth + 1) : items[i].kids[0] && depth < 6 ? await shape(z, pick, items[i].kids[0], spend, depth + 1) : "";
        if (x.tag === "inset" && k){
          var edge = function (side){ var e = attr(x, "inset" + side) || attr(x, "inset"), n = number(e) || 0; return Math.max(0, Math.min(50, e && e.type === 6 ? n * 108 : n)); };
          var l = edge("Left"), t = edge("Top");
          k = '<svg x="' + l + '" y="' + t + '" width="' + (108 - l - edge("Right")) + '" height="' + (108 - t - edge("Bottom")) + '" viewBox="0 0 108 108">' + k + "</svg>";
        }
        out += k;
      }
      return out;
    }
    if (x.tag === "shape"){
      var solid = x.kids.find(function (e){ return e.tag === "solid"; }), color = solid && solve(attr(solid, "color"), pick);
      return isColor(color) ? fill(color) : "";
    }
    return x.tag === "vector" ? vector(z, pick, x, spend) : "";
  }
  var serial = 0;
  async function vector(z, pick, x, spend){
    var defs = "", vw = num(x, "viewportWidth", 24), vh = num(x, "viewportHeight", 24);
    async function ink(a){                                           // a color, or a gradient kept in a file of its own
      a = solve(a, pick);
      if (isColor(a)) return paint(a);
      if (!a || !/\.xml$/.test(a.text || "")) return null;
      var u = await extract(z, a.text, CAP.picture), g = u && xml(u, spend), id = "g" + ++serial, stops = "";
      if (!g || g.tag !== "gradient") return null;
      spend(20000);
      var list = g.kids.filter(function (k){ return k.tag === "item"; }).slice(0, 50).map(function (k){ return [num(k, "offset", 0), attr(k, "color")]; });
      if (!list.length) list = [[0, attr(g, "startColor")], [0.5, attr(g, "centerColor")], [1, attr(g, "endColor")]];
      list.forEach(function (s){ var c = solve(s[1], pick); if (isColor(c)) stops += '<stop offset="' + s[0] + '" stop-color="' + paint(c).c + '" stop-opacity="' + paint(c).o + '"/>'; });
      var f = function (n){ return num(g, n, 0); };
      defs += num(g, "type", 0) === 1
        ? '<radialGradient id="' + id + '" gradientUnits="userSpaceOnUse" cx="' + f("centerX") + '" cy="' + f("centerY") + '" r="' + f("gradientRadius") + '">' + stops + "</radialGradient>"
        : '<linearGradient id="' + id + '" gradientUnits="userSpaceOnUse" x1="' + f("startX") + '" y1="' + f("startY") + '" x2="' + f("endX") + '" y2="' + f("endY") + '">' + stops + "</linearGradient>";
      return { c: "url(#" + id + ")", o: 1 };
    }
    async function walk(e){
      var out = "";
      for (var k of e.kids){
        spend(2000);
        if (k.tag === "group"){
          var px = num(k, "pivotX", 0), py = num(k, "pivotY", 0);
          out += '<g transform="translate(' + (num(k, "translateX", 0) + px) + " " + (num(k, "translateY", 0) + py) + ") rotate(" + num(k, "rotation", 0) + ") scale(" + num(k, "scaleX", 1) + " " + num(k, "scaleY", 1) + ") translate(" + -px + " " + -py + ')">' + await walk(k) + "</g>";
        } else if (k.tag === "path"){
          var line = string(attr(k, "pathData"), pick);
          if (!/^[\sMmLlHhVvCcSsQqTtAaZz0-9eE.,+-]*$/.test(line)) continue;
          var inside = await ink(attr(k, "fillColor")), edge = await ink(attr(k, "strokeColor"));
          out += '<path d="' + line + '" fill="' + (inside ? inside.c + '" fill-opacity="' + inside.o * num(k, "fillAlpha", 1) : "none") + '"' + (num(k, "fillType", 0) === 1 ? ' fill-rule="evenodd"' : "")
            + (edge ? ' stroke="' + edge.c + '" stroke-opacity="' + edge.o * num(k, "strokeAlpha", 1) + '" stroke-width="' + num(k, "strokeWidth", 0) + '"' : "") + "/>";
        }
        need(out.length < CAP.svg, "the icon is too big");
      }
      return out;
    }
    var art = await walk(x);
    return art && '<svg width="108" height="108" viewBox="0 0 ' + vw + " " + vh + '"><defs>' + defs + "</defs>" + art + "</svg>";
  }

  // ---------- What the app says about itself ----------
  async function open(blob){
    var spend = budget(), z = await openZip(blob), manifest;
    if (!z.byName.has("AndroidManifest.xml")){
      if (z.list.some(function (e){ return /\.apk$/i.test(e.name); })) refuse("This is a bundle with APK files inside. Unzip it, then open those one at a time.");
      refuse("This is a ZIP file, but there’s no Android app in it.");
    }
    if (z.twice.has("AndroidManifest.xml")) refuse("This file describes the app twice, and the two may not agree, so this page won’t guess.");
    try {
      manifest = xml(await extract(z, "AndroidManifest.xml", CAP.manifest), spend);
      need(manifest.tag === "manifest", "not a manifest");
    } catch (e){ refuse("The part that describes this app is damaged, so this page can’t read it."); }
    var pick = function (){ return null; };
    try { var res = await extract(z, "resources.arsc", CAP.table); if (res) pick = table(res, spend); }
    catch (e){ /* the name and icon are then missing; everything else is in the manifest */ }

    function all(from, tags){ return from ? from.kids.filter(function (k){ return tags.indexOf(k.tag) >= 0; }) : []; }
    function say(a, max){ try { return clean(string(a, pick), max); } catch (e){ return ""; } }
    var app = all(manifest, ["application"])[0], sdk = all(manifest, ["uses-sdk"])[0], min = solve(attr(sdk, "minSdkVersion"), pick), asks = new Map();
    all(manifest, ["uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"]).forEach(function (k){
      var name = say(attr(k, "name")), max = number(solve(attr(k, "maxSdkVersion"), pick));
      if (name && (!asks.has(name) || max == null)) asks.set(name, max);
    });
    var icon = "";
    try {
      var art = app ? await drawing(z, pick, attr(app, "icon"), spend, 0) : "";
      if (art && art.length < 8 * MB) icon = "data:image/svg+xml;base64," + C.base64(new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 108 108">' + art + "</svg>"));
    } catch (e){ /* no icon is shown */ }
    var own = manifest.own, files = 0, unpacked = 0;
    z.list.forEach(function (e){ if (!/\/$/.test(e.name)){ files++; unpacked += e.size; } });
    return {
      zip: z, icon: icon, size: blob.size, files: files, unpacked: unpacked,
      name: say(attr(app, "label"), 120), id: say(own.get("package")), version: say(attr(manifest, "versionName"), 80),
      piece: say(own.get("split")),
      pieces: string(attr(manifest, "requiredSplitTypes"), pick) !== "" || !!(attr(manifest, "isSplitRequired") || {}).value
        || all(app, ["meta-data"]).some(function (k){ return say(attr(k, "name")) === "com.android.vending.splits.required" && !!(attr(k, "value") || {}).value; }),
      minSdk: min && min.type === 3 ? clean(min.text, 40) : number(min) || 1,
      permissions: Array.from(asks, function (x){ return { name: x[0], maxSdk: x[1] }; })
    };
  }

  // ---------- Signatures ----------
  // Every kind Android has: v1 lists a hash of each file; v2, v3, and v3.1 hash the whole
  // APK in 1 MB pieces and sit in a block just before the ZIP's list of contents.
  var SCHEME = { 0x7109871a: "v2", 0xf05368c0: "v3", 0x1b93ad61: "v3.1" };
  // Other things known to sit in that block: padding, Google's own records, a source stamp.
  var EXPECTED = [0x42726577, 0x504b4453, 0x2146444e, 0x2b09189e, 0x6dff800d];
  var ALGORITHM = { 0x0101: ["SHA-256", true], 0x0102: ["SHA-512", true], 0x0103: ["SHA-256"], 0x0104: ["SHA-512"], 0x0201: ["SHA-256"], 0x0202: ["SHA-512"], 0x0301: ["SHA-256"] };
  var V3_STRIPPED = 0xbeeff00d;

  function item(u, p){ need(p + 4 <= u.length, "bad signing block"); var n = view(u).getUint32(p, true); need(p + 4 + n <= u.length, "bad signing block"); return u.subarray(p + 4, p + 4 + n); }
  function items(u){
    var out = [], p = 0;
    while (p < u.length){ need(out.length < 100, "too many signers"); var x = item(u, p); out.push(x); p += 4 + x.length; }
    return out;
  }
  function pair(u){ return [view(u).getUint32(0, true), u.subarray(4)]; }

  // Android's rule: hash each 1 MB of the three parts, then hash the hashes. The end record
  // is read as it was before signing, when the list of contents began where the block is now.
  async function contents(z, block, hash, tick){
    var tail = await read(z.blob, z.end, z.blob.size - z.end), sums = [], done = 0;
    view(tail).setUint32(16, block, true);
    async function one(u){
      var x = new Uint8Array(u.length + 5);
      x[0] = 0xa5; view(x).setUint32(1, u.length, true); x.set(u, 5);
      sums.push(new Uint8Array(await root.crypto.subtle.digest(hash, x)));
      done += u.length; tick(done / z.blob.size);
    }
    for (var r of [[0, block], [z.dir, z.end]]) for (var p = r[0]; p < r[1]; p += MB) await one(await read(z.blob, p, Math.min(MB, r[1] - p)));
    await one(tail);
    var len = sums[0].length, all = new Uint8Array(5 + len * sums.length);
    all[0] = 0x5a; view(all).setUint32(1, sums.length, true);
    sums.forEach(function (s, i){ all.set(s, 5 + i * len); });
    return new Uint8Array(await root.crypto.subtle.digest(hash, all));
  }

  async function signature(app, tick){
    var z = app.zip, out = { state: "unsigned", schemes: [], signers: [], loose: false }, sums = {}, checks = [], ids = new Set(), stripped = false;
    tick = tick || function (){ /* nobody is watching */ };
    function add(cert){ if (!out.signers.some(function (s){ return s.fingerprint === cert.fingerprint; })) out.signers.push({ name: cert.name, fingerprint: cert.fingerprint }); }
    var one = z.list.some(function (e){ return /^META-INF\/[^/]+\.(RSA|DSA|EC)$/i.test(e.name); });
    if (one) out.schemes.push("v1");

    var foot = z.dir >= 32 ? await read(z.blob, z.dir - 24, 24) : null;
    if (foot && new TextDecoder().decode(foot.subarray(8)) === "APK Sig Block 42"){
      var size = view(foot).getUint32(0, true), at = z.dir - size - 8;
      need(view(foot).getUint32(4, true) === 0 && size >= 24 && size <= CAP.block && at >= 0, "bad signing block");
      var b = await read(z.blob, at, size - 16), d = view(b), p = 8;
      while (p + 12 <= b.length){
        var len = d.getUint32(p, true), id = d.getUint32(p + 8, true), scheme = SCHEME[id];
        need(d.getUint32(p + 4, true) === 0 && len >= 4 && p + 8 + len <= b.length, "bad signing block");
        if (scheme){
          need(!ids.has(id), "bad signing block"); ids.add(id); out.schemes.push(scheme);
          var signers = items(item(b.subarray(p + 12, p + 8 + len), 0));
          need(signers.length && signers.length <= CAP.signers, "bad signing block");
          for (var s of signers) checks.push(await checkBlock(s, scheme, at));
        } else if (EXPECTED.indexOf(id) < 0) out.loose = true;
        p += 8 + len;
      }
    }
    if (ids.size){
      if (stripped && !ids.has(0xf05368c0)) checks.push(false);
    } else {
      out.loose = false;
      if (one) await checkV1();
    }
    out.schemes.sort();
    if (checks.length) out.state = checks.indexOf(false) >= 0 ? "changed" : checks.indexOf(null) >= 0 ? "unchecked" : "unchanged";
    return out;

    async function checkBlock(s, scheme, at){                        // -> true, false, or null (can't be checked here)
      var signed = item(s, 0), q = 4 + signed.length, r = 0, v3 = scheme !== "v2", result = null;
      var digests = item(signed, 0); r += 4 + digests.length;
      var certs = items(item(signed, r)); r += 4 + item(signed, r).length;
      need(certs.length, "bad signing block");
      if (v3){ if (!same(signed.subarray(r, r + 8), s.subarray(q, q + 8))) return false; q += 8; }
      else if (r + 4 <= signed.length && items(item(signed, r)).some(function (a){ var x = pair(a); return x[0] === V3_STRIPPED && x[1].length >= 4 && view(x[1]).getUint32(0, true) === 3; })) stripped = true;
      var sigs = items(item(s, q)).map(pair); q += 4 + item(s, q).length;
      var key = item(s, q), cert = await C.certificate(certs[0]), want = new Map(items(digests).map(pair));
      add(cert);
      if (!same(cert.key, key)) return false;
      for (var g of sigs){
        var how = ALGORITHM[g[0]];
        if (!how) continue;
        var ok = await C.verify(key, how[0], item(g[1], 0), signed, how[1]);
        if (ok === null) continue;
        if (!ok || !want.has(g[0])) return false;
        if (!sums[how[0]]) sums[how[0]] = await contents(z, at, how[0], tick);
        if (!same(item(want.get(g[0]), 0), sums[how[0]])) return false;
        result = true;
      }
      return result;
    }

    // v1. The signature covers a list, the list holds a hash of every file, and so every file
    // has to be unpacked and hashed.
    async function checkV1(){
      var FILE = "META-INF/MANIFEST.MF", list = await extract(z, FILE, CAP.v1), total = 0, seen = new Set(), left = z.blob.size, covers = [];
      need(z.twice.size === 0, "two files share a name");
      if (!list){ checks.push(false); return; }
      var listed = sections(list), whole = {};
      async function digest(kind, u){ return new Uint8Array(await root.crypto.subtle.digest(kind, u)); }
      for (var e of z.list){
        var m = /^META-INF\/([^/]+)\.(RSA|DSA|EC)$/i.exec(e.name);
        if (!m) continue;
        need(out.signers.length < CAP.signers, "too many signers");
        var p7 = C.pkcs7(await extract(z, e.name, CAP.v1)), sf = await extract(z, "META-INF/" + m[1] + ".SF", CAP.v1);
        if (!sf){ checks.push(false); continue; }
        need(p7.signers.length, "nobody signed it");
        var who = await C.signer(p7, p7.signers[0], sf), says = sections(sf), h = strongest(says.main, "-digest-manifest");
        add(who.cert); covers.push(says.map);
        if (/\b[23]\b/.test(says.main.get("x-android-apk-signed") || "")) checks.push(false);   // a newer signature was here, and was removed
        if (who.ok !== true){ checks.push(who.ok); continue; }
        if (h && !whole[h.kind]) whole[h.kind] = await digest(h.kind, list);
        if (h && same(h.sum, whole[h.kind])) checks.push(true);
        else {                                                       // the list may have grown since, for a second signer: check it line by line
          var fine = says.map.size > 0;
          for (var x of listed.map){
            var part = says.map.get(x[0]), ph = part && strongest(part.set, "-digest");
            if (!ph || !same(ph.sum, await digest(ph.kind, list.subarray(x[1].from, x[1].to)))){ fine = false; break; }
          }
          checks.push(fine);
        }
      }
      if (checks.indexOf(true) < 0 || checks.indexOf(false) >= 0) return;
      for (e of z.list){
        if (/\/$/.test(e.name)) continue;
        let name = e.name, line = listed.map.get(name), meta = /^META-INF\//.test(e.name);
        seen.add(e.name);
        if (!meta && !(line && covers.every(function (c){ return c.has(name); }))){ checks.push(false); return; }   // added after signing
        if (!line){
          if (!/^META-INF\/([^/]+\.(SF|RSA|DSA|EC)|MANIFEST\.MF)$/i.test(e.name)) out.loose = true;
          continue;
        }
        var sum = strongest(line.set, "-digest"), r, got, hash = sum && C.hasher(sum.kind), parts = [];
        if (!sum){ checks.push(null); return; }
        try { r = await place(z, e); } catch (_){ checks.push(false); return; }
        var feed = hash ? function (u){ hash.add(u); } : function (u){ parts.push(u); };
        if (e.method === 8){
          // Packed data that won't unpack can't be what was signed.
          try { total += await inflate(z.blob.slice(r[0], r[1]), Math.min(CAP.unpacked - total, hash ? Infinity : 64 * MB), feed); }
          catch (err){ if (err instanceof TypeError){ checks.push(false); return; } throw err; }
        }
        else for (var p = r[0]; p < r[1]; p += MB){ need(hash || r[1] - r[0] <= 64 * MB, "a part is too big"); feed(await read(z.blob, p, Math.min(MB, r[1] - p))); total += MB; }
        need(total < CAP.unpacked, "the app unpacks past the limit");
        got = hash ? hash.end() : new Uint8Array(await root.crypto.subtle.digest(sum.kind, await new Blob(parts).arrayBuffer()));
        left -= r[1] - r[0]; tick(1 - Math.max(0, left) / z.blob.size);
        if (!same(got, sum.sum)){ if (meta) out.loose = true; else { checks.push(false); return; } }
      }
      for (var gone of listed.map.keys()) if (!seen.has(gone) && !/^META-INF\/|\/$/.test(gone)){ checks.push(false); return; }   // removed after signing
    }
  }

  // The v1 lists: "Key: value" lines, wrapped at 72 bytes with a leading space, in sections
  // split by blank lines. Kept as bytes until the end, because a wrap can cut a letter in two.
  function sections(u){
    var s = new TextDecoder("latin1").decode(u), p = 0, out = { main: null, map: new Map() }, set = new Map(), from = 0, key = "";
    function close(to){
      if (!out.main) out.main = set;
      else if (set.size){
        var name = set.get("name");
        need(name != null && out.map.size < CAP.entries, "bad list of files");
        name = new TextDecoder().decode(Uint8Array.from(name, function (c){ return latin(c); }));
        need(!out.map.has(name), "a file is listed twice");
        out.map.set(name, { set: set, from: from, to: to });
      }
      set = new Map(); from = to; key = "";
    }
    while (p < s.length){
      var a = s.indexOf("\n", p), end = a < 0 ? s.length : a, line = s.slice(p, end && s[end - 1] === "\r" && end > p ? end - 1 : end);
      p = a < 0 ? s.length : a + 1;
      if (!line){ close(p); continue; }
      if (line[0] === " " && key){ need(set.get(key).length < 70000, "bad list of files"); set.set(key, set.get(key) + line.slice(1)); continue; }
      var c = line.indexOf(": ");
      if (c > 0){ key = line.slice(0, c).toLowerCase(); set.set(key, line.slice(c + 2)); }
    }
    close(s.length);
    return out;
  }
  // "latin1" is Windows-1252 in browsers, which moves 27 characters. Put them back.
  var MOVED = new Map(Array.from(new TextDecoder("latin1").decode(Uint8Array.from({ length: 32 }, function (_, i){ return 128 + i; })), function (c, i){ return [c, 128 + i]; }));
  function latin(c){ return MOVED.has(c) ? MOVED.get(c) : c.charCodeAt(0) & 255; }
  function strongest(set, suffix){
    for (var x of [["sha-512", "SHA-512"], ["sha-384", "SHA-384"], ["sha-256", "SHA-256"], ["sha1", "SHA-1"], ["sha-1", "SHA-1"]]){
      var v = set && set.get(x[0] + suffix);
      if (v){ try { return { kind: x[1], sum: Uint8Array.from(atob(v.trim()), function (c){ return c.charCodeAt(0); }) }; } catch (e){ return null; } }
    }
    return null;
  }

  root.APKCORE = { open: open, signature: signature };
})(typeof window !== "undefined" ? window : globalThis);
