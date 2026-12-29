/* apk-core: reads an Android app (.apk) without running any of it. No DOM, no libraries,
   no network. sign-core.js must load first.

   The file is treated as hostile. It is read in slices, never whole; every size, count, and
   offset it claims is checked or capped; and the work one file can cause is counted, so a
   file built to loop or to unpack forever is given up on.

   The rule behind the checks: a file can be built so that Android and this page read it
   differently, to hide something from the page. So the manifest and the resource table are
   accepted only in the one form that real build tools write, measured on 442 real apps, and
   anything else is refused, or called unchecked. It is never guessed at, and never shown as
   complete. Before loosening a check, find the real app that needs it.

   APKCORE.open(file, tick)      -> what the app says about itself
   APKCORE.signature(app, tick)  -> who signed it, and whether it changed since */
(function (root) {
  "use strict";
  var C = root.SIGNCORE, need = C.need, view = C.view, read = C.read, clean = C.clean, same = C.same;
  var MB = 1 << 20;
  var CAP = { directory: 32 * MB, manifest: 4 * MB, table: 64 * MB, picture: 4 * MB, side: 2048, block: 32 * MB, v1: 16 * MB,
    unpacked: 1536 * MB, text: 65536, elements: 50000, depth: 64, signers: 10, work: 40e6, svg: MB,
    beside: 65536, extra: 32, newest: 37, common: 33 };   // beside, extra: bytes a signature doesn't cover, more than any real app has; newest: Android 17; common: most phones have this one or a newer one

  // A sentence the visitor can read. Any other error gets a general one from the page.
  function refuse(sentence){ var e = new Error(sentence); e.say = sentence; throw e; }
  function budget(){
    var left = CAP.work;
    return function (n){ left -= n; need(left > 0, "the file is too tangled to read"); };
  }

  // Lets the page catch up, so that Clear and scrolling work during a long job. A timer would
  // do, but browsers slow those down to one a second in a tab nobody is looking at.
  function pause(){
    return new Promise(function (go){ var c = new MessageChannel(); c.port1.onmessage = function (){ c.port1.close(); go(); }; c.port2.postMessage(0); });
  }

  // Unpacks deflated data and hands over each piece. Stops at `cap` bytes, so a ZIP bomb
  // costs the cap and not what it claims.
  async function inflate(blob, cap, each, tick){
    var r = blob.stream().pipeThrough(new DecompressionStream("deflate-raw")).getReader(), total = 0, rested = performance.now();
    for (;;){
      if (performance.now() - rested > 40){ await pause(); rested = performance.now(); }
      var x = await r.read();
      if (x.done) return total;
      total += x.value.length;
      try { need(total <= cap, "a part unpacks past the limit"); if (tick) tick(); each(x.value); }
      catch (e){ r.cancel().catch(function (){ /* already stopping */ }); throw e; }
    }
  }

  // ---------- ZIP ----------
  // File names are compared byte for byte, because reading them as text can make two
  // different names look the same. "latin1" gives every byte a character of its own.
  function bytes(u){ return new TextDecoder("latin1").decode(u); }
  async function openZip(blob){
    var not = "This isn’t an Android app, or the file was cut short.", odd = "This file’s list of contents is damaged, so this page can’t read it.";
    if (blob.size < 22) refuse(not);
    if (blob.size >= 4294967295) refuse("This file is over 4 GB, which is more than an APK can be.");
    var n = Math.min(blob.size, 65557), t = await read(blob, blob.size - n, n), d = view(t), at = n - 22;
    while (at >= 0 && d.getUint32(at, true) !== 0x06054b50) at--;
    if (at < 0 || d.getUint16(at + 20, true) !== n - at - 22) refuse(not);
    var count = d.getUint16(at + 10, true), size = d.getUint32(at + 12, true), off = d.getUint32(at + 16, true), end = blob.size - n + at;
    if (off + size > end) refuse(not);
    if (size > CAP.directory) refuse("This file’s list of contents is too big for this page to read.");
    var c = await read(blob, off, size), v = view(c), p = 0, k;
    var z = { blob: blob, dir: off, dirEnd: off + size, end: end, list: [], byName: new Map(), twice: new Set() };   // a Map: "__proto__" is a legal file name
    for (k = 0; k < count; k++){
      if (p + 46 > size || v.getUint32(p, true) !== 0x02014b50) refuse(odd);
      var nl = v.getUint16(p + 28, true), next = p + 46 + nl + v.getUint16(p + 30, true) + v.getUint16(p + 32, true);
      if (next > size) refuse(odd);
      var e = { name: bytes(c.subarray(p + 46, p + 46 + nl)), flags: v.getUint16(p + 8, true), method: v.getUint16(p + 10, true), crc: v.getUint32(p + 16, true),
        packed: v.getUint32(p + 20, true), size: v.getUint32(p + 24, true), at: v.getUint32(p + 42, true),
        beside: v.getUint16(p + 30, true), comment: v.getUint16(p + 32, true) };
      if (z.byName.has(e.name)) z.twice.add(e.name); else z.byName.set(e.name, e);
      z.list.push(e); p = next;
    }
    if (p !== size || d.getUint16(at + 8, true) !== count) refuse(odd);   // more in the list than it says
    return z;
  }
  // Where an entry's bytes are. Android treats any method but "deflate" as "not packed" and
  // then goes by the unpacked size, so the two sizes must agree.
  async function place(z, e){
    var len = e.name.length, u = await read(z.blob, e.at, 30 + len), h = view(u);
    need(h.getUint32(0, true) === 0x04034b50, "a part of the file is not where it should be");
    need(h.getUint16(26, true) === len && bytes(u.subarray(30)) === e.name, "a part has two names");
    need(e.method === 8 || e.packed === e.size, "a part has two sizes");
    // The same facts stand in front of the data, unless they were written after it.
    need(h.getUint16(8, true) === e.method && h.getUint16(6, true) === e.flags, "a part is packed two ways");
    need(e.flags & 8 || h.getUint32(14, true) === e.crc && h.getUint32(18, true) === e.packed && h.getUint32(22, true) === e.size, "a part has two sizes");
    var from = e.at + 30 + len + h.getUint16(28, true);
    need(from + e.packed <= z.dir, "a part lies outside the file");
    return [from, from + e.packed];
  }
  async function unpack(z, e, cap, tick){
    var r = await place(z, e);
    need(r[1] - r[0] <= cap, "a part is too big");
    if (e.method !== 8) return read(z.blob, r[0], r[1] - r[0]);
    var parts = [], n = await inflate(z.blob.slice(r[0], r[1]), cap, function (u){ parts.push(u); }, tick);
    need(n === e.size, "a part has two sizes");
    var out = new Uint8Array(n), p = 0;
    parts.forEach(function (u){ out.set(u, p); p += u.length; });
    return out;
  }
  async function extract(z, name, cap, spend, tick){
    var e = z.byName.get(bytes(new TextEncoder().encode(name)));
    if (!e) return null;
    spend(20000 + e.packed);                                         // even a part that unpacks to nothing has to be read
    var u = await unpack(z, e, cap, tick);
    spend(u.length);
    return u;
  }

  // ---------- Android's packed XML and resource table ----------
  // Android writes characters past U+FFFF (emoji) as two 3-byte halves, which is not valid
  // UTF-8, so those are put together here. Anything else that isn't valid is refused: Android
  // would read some of it as ordinary letters.
  var STRICT = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  function utf8(b){
    var s = "", i = 0, j;
    while (i < b.length){
      for (j = i; j < b.length && !(b[j] === 0xed && b[j + 1] >= 0xa0); j++);
      if (j > i) s += STRICT.decode(b.subarray(i, j));
      if (j < b.length){ need(b[j + 1] < 0xc0 && (b[j + 2] & 0xc0) === 0x80, "bad text"); s += String.fromCharCode(0xd000 | (b[j + 1] & 63) << 6 | b[j + 2] & 63); }
      i = j + 3;
    }
    return s.replace(/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g, "\ufffd");
  }
  // A table of texts. Real tools write them one after another from place 0, each with a zero at
  // the end and none inside, and nothing after the last one but padding. Android would also read
  // tables with overlaps, gaps, and zeros, and not always the way this page would.
  function strings(u, o, plain){
    var d = view(u), stop = o + d.getUint32(o + 4, true), n = d.getUint32(o + 8, true), styles = d.getUint32(o + 12, true), flags = d.getUint32(o + 16, true);
    var from = o + d.getUint32(o + 20, true), tail = d.getUint32(o + 24, true), at = [], p = from, i, x;
    need(d.getUint16(o + 2, true) === 28 && (flags === 0 || flags === 256) && !(plain && styles) && !styles === !tail, "bad text table");
    need(o + 28 + (n + styles) * 4 <= stop && (!n || from === o + 28 + (n + styles) * 4), "bad text table");
    if (tail) stop = o + tail;
    // A length takes one unit, or two with the top bit set if it doesn't fit in one.
    function size(unit){
      var top = unit === 1 ? 128 : 32768, v = unit === 1 ? u[p] : d.getUint16(p, true);
      p += unit;
      if (!(v & top)) return v;
      v = (v & top - 1) * top * 2 + (unit === 1 ? u[p] : d.getUint16(p, true)); p += unit;
      need(v >= top, "bad text");
      return v;
    }
    for (i = 0; i < n; i++){
      need(d.getUint32(o + 28 + i * 4, true) === p - from && p + 3 - !flags <= stop, "texts out of place");
      var units = size(flags ? 1 : 2), len = flags ? size(1) : units * 2, end = p + len;
      need(end + (flags ? 1 : 2) <= stop, "bad text");
      if (flags) x = u.indexOf(0, p);
      else for (x = p; x < end && d.getUint16(x, true); x += 2);
      need(x === end && (flags || !d.getUint16(end, true)), "a zero in the wrong place");
      at.push(p, end, units); p = end + (flags ? 1 : 2);
    }
    need(!n || stop - p >= 0 && stop - p < 4, "something behind the texts");
    for (; n && p < stop; p++) need(!u[p], "something behind the texts");
    return function (i){
      need(i < n, "no such text");
      var b = u.subarray(at[i * 3], at[i * 3 + 1]), s = flags ? utf8(b) : new TextDecoder("utf-16le", { ignoreBOM: true }).decode(b);
      need(s.length === at[i * 3 + 2], "bad text");
      return s;
    };
  }
  // The attributes this page uses, by Android's own number for each. Android goes by the
  // number and not the name, and finds them only in rising order. A few have no number
  // (package and split), and those it finds by name.
  var ATTR = { 0x01010001: "label", 0x01010002: "icon", 0x01010003: "name", 0x01010006: "permission", 0x01010007: "readPermission", 0x01010008: "writePermission", 0x01010024: "value", 0x01010199: "drawable", 0x0101020c: "minSdkVersion",
    0x0101021c: "versionName", 0x01010270: "targetSdkVersion", 0x01010271: "maxSdkVersion", 0x01010591: "isSplitRequired", 0x0101064e: "requiredSplitTypes" };
  var NUMBERED = new Set(Object.values(ATTR)), NONE = 0xffffffff;
  // Packed XML: texts, numbers for attribute names, then the elements. `texts` on the outer
  // element is every text in the file, used or not. In a manifest (`main`) tools keep to an even
  // narrower form than in the drawings an icon is made of.
  function xml(u, spend, main){
    var d = view(u), p = 8, ids = [], texts = [], top = null, stack = [], opened = 0, count = 0, i;
    need(d.getUint16(0, true) === 3 && d.getUint16(2, true) === 8 && d.getUint32(4, true) === u.length, "not packed XML");
    function part(type, head){
      need(d.getUint16(p, true) === type && d.getUint16(p + 2, true) === head, "a part of an unknown kind");
      var size = d.getUint32(p + 4, true);
      need(size >= head && !(size & 3) && p + size <= u.length, "a part doesn’t fit");
      return size;
    }
    var size = part(1, 28), get = strings(u, p, true), n = d.getUint32(p + 8, true);
    spend(size + n * 16);
    for (i = 0; i < n; i++) texts.push(get(i));
    function text(i){ need(i < n, "no such text"); return texts[i]; }
    p += size;
    if (main || d.getUint16(p, true) === 0x180){
      size = part(0x180, 8); spend(size);
      for (i = p + 8; i < p + size; i += 4) ids.push(d.getUint32(i, true));
      need(ids.length <= n && new Set(ids).size === ids.length && ids.indexOf(0) < 0, "bad list of numbers");
      p += size;
    }
    for (; p < u.length; p += size){
      var type = d.getUint16(p, true), b = p + 16;
      size = part(type, 16);
      if (type === 0x100){ need((!main || !top) && size === 24, "a part out of place"); opened++; }
      else if (type === 0x101) need(top && (!main || !stack.length) && size === 24 && opened-- > 0, "a part out of place");
      else if (type === 0x102){
        need(++count < CAP.elements && stack.length < CAP.depth, "too big");
        need((!top || stack.length) && size >= 36 && d.getUint32(b, true) === NONE, "bad element");
        var el = { tag: text(d.getUint32(b + 4, true)), byId: new Map(), byName: new Map(), own: new Map(), said: [], kids: [] }, last = 0, q = b + 20;
        need(d.getUint16(b + 8, true) === 20 && d.getUint16(b + 10, true) === 20 && size === 36 + d.getUint16(b + 12, true) * 20, "bad element");
        for (; q < p + size; q += 20){
          spend(8);
          var space = d.getUint32(q, true), name = d.getUint32(q + 4, true), key = ids[name] || 0, kind = u[q + 15], raw = d.getUint32(q + 8, true), value = d.getUint32(q + 16, true);
          var a = { type: kind, value: value, text: kind === 3 ? text(value) : null };
          need(d.getUint16(q + 12, true) === 8 && !u[q + 14] && (space === NONE ? !key : key || !main), "bad attribute");
          name = text(name);
          need(raw === NONE && !(main && kind === 3) || kind !== 3 && text(raw) != null || text(raw) === a.text, "an attribute says two things");
          if (space === NONE){ need(!el.own.has(name), "an attribute is there twice"); el.own.set(name, a); }
          else if (text(space) != null && !el.byName.has(name)) el.byName.set(name, a);
          if (key){
            need(key > last, "an attribute is there twice, or out of order"); last = key;
            if (ATTR[key]) el.byId.set(ATTR[key], a);
          }
          if (kind === 3) el.said.push([ATTR[key], a.text]);
        }
        if (stack.length) stack[stack.length - 1].kids.push(el); else top = el;
        stack.push(el);
      } else if (type === 0x104) need(!main && size === 28, "a part out of place");   // loose text
      else need(type === 0x103 && size === 24 && stack.length && d.getUint32(b, true) === NONE && text(d.getUint32(b + 4, true)) === stack.pop().tag, "an element ends in the wrong place");
    }
    need(top && !stack.length && !opened, "an element never ends");
    top.texts = texts;
    return top;
  }
  function attr(el, name){ return el && (NUMBERED.has(name) ? el.byId.get(name) : el.byName.get(name)) || null; }

  // A few colors that live in Android itself and not in the app.
  var ANDROID = { 0x0106000b: 0xffffffff, 0x0106000c: 0xff000000, 0x0106000d: 0 };
  var SWAP = "This app can change what its own permissions mean, so this page can’t say what it asks for.";
  function table(u, spend){
    var d = view(u), p = 12, types = new Map(), copies = new Map(), count = 0;
    need(d.getUint16(0, true) === 2 && d.getUint16(2, true) === 12 && d.getUint32(4, true) === u.length && d.getUint16(p, true) === 1 && p + d.getUint32(p + 4, true) <= u.length, "not a resource table");
    spend(d.getUint32(p + 8, true));
    var text = strings(u, p, false);
    // Copies for a kind of phone few people have: a country, a screen shape, a car, a watch,
    // or a newer Android than most have. An icon found only there isn't shown.
    function rare(c){
      var stop = c + d.getUint32(c, true), any = function (a, b){ return some(c, a, b); };
      return any(4, 8) || any(12, 14) || any(16, 24) || any(28, 29) || any(30, 36) || any(48, 64) || (u[c + 29] & 15) > 1 && stop > c + 29
        || !u[c + 8] && any(9, 12) || d.getUint16(c + 24, true) > CAP.common;
    }
    function some(c, a, b){ for (b = Math.min(b + c, c + d.getUint32(c, true)), a += c; a < b; a++) if (u[a]) return true; return false; }
    for (p += d.getUint32(p + 4, true); p < u.length; p = end){
      var end = p + d.getUint32(p + 4, true), q = p + d.getUint16(p + 2, true), pack = d.getUint32(p + 8, true);
      need(d.getUint16(p, true) === 0x200 && end <= u.length && (q === p + 284 || q === p + 288) && pack < 256, "a part doesn’t fit");
      // Number 1 is Android itself, and a part of this kind gives attributes new numbers.
      // Together they could turn one permission in the manifest into another.
      if (pack === 1) refuse(SWAP);
      while (q < end){
        var kind = d.getUint16(q, true), head = d.getUint16(q + 2, true), len = d.getUint32(q + 4, true);
        if (kind === 0x206) refuse(SWAP);
        need(len >= 8 && head >= 8 && head <= len && q + len <= end && (kind === 1 || kind >= 0x201 && kind <= 0x205), "a part doesn’t fit");
        if (kind === 0x201){
          need(++count < 50000, "too many resources");
          var id = (pack << 24 | u[q + 8] << 16) >>> 0, c = q + 20;     // c: which phones this copy is for
          var t = { at: q, end: q + len, base: q + head, flags: u[q + 9], n: d.getUint32(q + 12, true), first: q + d.getUint32(q + 16, true),
            lang: u[c + 8] ? String.fromCharCode(u[c + 8], u[c + 9]) : "", density: d.getUint16(c + 14, true), sdk: d.getUint16(c + 24, true),
            night: d.getUint32(c, true) >= 32 && (u[c + 29] & 0x30) === 0x20,
            // For which language: 0 for any, 1 for English, 2 for U.S. English, -1 for another.
            // Then: only for some networks, and only for some phones, by anything but Android's version.
            tier: !some(c, 8, 12) ? 0 : bytes(u.subarray(c + 8, c + 10)) !== "en" ? -1 : !some(c, 10, 12) ? 1 : bytes(u.subarray(c + 10, c + 12)) === "US" ? 2 : -1,
            net: some(c, 4, 8), part: some(c, 4, 8) || some(c, 12, 24) || some(c, 26, 64) };
          need(head === 20 + d.getUint32(c, true) && t.first >= t.base + t.n * (t.flags & 2 ? 2 : 4) && t.first <= t.end, "a part doesn’t fit");
          if (!types.has(id)) { types.set(id, []); copies.set(id, []); }
          copies.get(id).push(t);
          if (!rare(c)) types.get(id).push(t);
        }
        q += len;
      }
      need(q === end, "a part doesn’t fit");
    }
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
    // Everything a resource can turn out to be: on any phone there is, or on those set to U.S.
    // English with the Android version `from` or newer. A null among them is a phone that finds nothing.
    pick.every = function every(id, from, depth){
      var mine = (copies.get((id & 0xffff0000) >>> 0) || []).map(function (t){ spend(4); return { t: t, x: entry(t, id & 0xffff) }; }).filter(function (m){ return m.x; }), out = [], found = false;
      // The language counts for more than the rest, and after it the first copy that fits all phones ends the search.
      if (from != null) mine = [2, 1, 0].map(function (tier){
        var here = mine.filter(function (m){ return m.t.tier === tier && (!found || m.t.net); });
        var fits = here.filter(function (m){ return !m.t.part && m.t.sdk <= from; }), top = Math.max.apply(null, fits.map(function (m){ return m.t.sdk; }));
        if (fits.length) found = true;
        return here.filter(function (m){ return fits.indexOf(m) < 0 || m.t.sdk === top; });
      }).flat();
      if (from == null ? !mine.length : !found) out.push(null);
      mine.forEach(function (m){
        var x = m.x;
        if (x.type === 1) out = out.concat(x.value && (depth || 0) < 8 && out.length < 1000 ? every(x.value, from, (depth || 0) + 1) : [null]);
        else out.push({ type: x.type, value: x.value, text: x.type === 3 ? text(x.value) : null });
      });
      return out;
    };
    return pick;
    // The value most phones would use: no special language, light mode, and the sharpest picture.
    function pick(id, depth){
      if (id in ANDROID) return { type: 0x1c, value: ANDROID[id], text: null };
      var best = null, rank = function (t){ return [t.night ? 0 : 1, t.lang ? t.lang === "en" ? 1 : 0 : 2, t.density, t.sdk]; };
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
    }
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
    var u = await extract(z, a.text, CAP.picture, spend, z.tick);
    if (!u) return "";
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
      var u = await extract(z, a.text, CAP.picture, spend, z.tick), g = u && xml(u, spend), id = "g" + ++serial, stops = "";
      if (!g || g.tag !== "gradient") return null;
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
  // Every permission this page explains. A name like these somewhere in the manifest that isn't
  // a request, a definition, or a guard on a part of the app means the list may be incomplete.
  var KNOWN = /^(android\.permission\.(health\.)?[A-Z0-9_]+|com\.android\.voicemail\.permission\.ADD_VOICEMAIL|uses-permission.*)$/;
  var ASKING = ["uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"], NAMES = ASKING.concat("permission", "permission-group", "permission-tree");
  // Powers that aren't permissions: a person turns them on in Settings, for a part of the app
  // that only Android may start. A device admin was once allowed without that guard.
  var POWERS = ["BIND_ACCESSIBILITY_SERVICE", "BIND_DEVICE_ADMIN", "BIND_NOTIFICATION_LISTENER_SERVICE", "BIND_VPN_SERVICE", "BIND_INPUT_METHOD"];
  async function open(blob, tick){
    var spend = budget(), z = await openZip(blob), manifest;
    z.tick = tick;
    if (!z.byName.has("AndroidManifest.xml")){
      if (z.list.some(function (e){ return /\.apk$/i.test(e.name); })) refuse("This is a bundle with APK files inside. Unzip it, then open those one at a time.");
      refuse("This is a ZIP file, but there’s no Android app in it.");
    }
    if (z.twice.has("AndroidManifest.xml") || z.twice.has("resources.arsc")) refuse("This file describes the app twice, and the two may not agree, so this page won’t guess.");
    var own, app, sdk, asks = new Map(), seen = new Set(), complete = true, pick = function (){ return null; };
    pick.every = function (){ return [null]; };
    // Android reads some elements wherever they are, and tools only ever write them in one place.
    function visit(el, parent){
      need(!/^uses-permission/.test(el.tag) || ASKING.indexOf(el.tag) >= 0, "an unknown kind of permission");
      need(ASKING.concat("application", "uses-sdk").indexOf(el.tag) < 0 || parent === manifest, "an element in the wrong place");
      need(!parent || el.tag !== "manifest" && !el.own.has("package") && !el.own.has("split"), "a name in the wrong place");
      seen.add(el.tag);
      el.said.forEach(function (x){
        seen.add(x[1]);
        if (KNOWN.test(x[1]) && !/permission$/i.test(x[0]) && !(x[0] === "name" && NAMES.indexOf(el.tag) >= 0)) complete = false;
      });
      el.kids.forEach(function (k){ visit(k, el); });
    }
    function all(from, tags){ return from ? from.kids.filter(function (k){ return tags.indexOf(k.tag) >= 0; }) : []; }
    try {
      manifest = xml(await extract(z, "AndroidManifest.xml", CAP.manifest, spend, tick), spend, true);
      visit(manifest, null);
      if (manifest.texts.some(function (t){ return KNOWN.test(t) && !seen.has(t); })) complete = false;
      own = manifest.own; app = all(manifest, ["application"]); sdk = all(manifest, ["uses-sdk"]);
      need(manifest.tag === "manifest" && app.length <= 1 && sdk.length <= 1, "not a manifest");
      need(!sdk[0] || !["minSdkVersion", "targetSdkVersion"].some(function (n){ return (attr(sdk[0], n) || {}).type === 1; }), "an Android version kept elsewhere");
      need((own.get("package") || {}).text && (!own.has("split") || own.get("split").type === 3), "no name");
      all(manifest, ASKING).forEach(function (k){
        var name = clean((attr(k, "name") || {}).text), max = attr(k, "maxSdkVersion");
        need(name, "a permission without a name");
        // Android takes only a whole number above 0 as a limit, and each line counts by itself.
        max = max && max.type >= 0x10 && max.type <= 0x1f && max.value && max.value <= CAP.newest ? max.value : null;
        asks.set(name, !asks.has(name) ? max : max == null || asks.get(name) == null ? null : Math.max(max, asks.get(name)));
      });
    } catch (e){
      if (e.name === "NotReadableError") throw e;
      refuse("The part that describes this app is damaged or built in an unusual way, so this page can’t read it.");
    }
    app = app[0]; sdk = sdk[0];
    try { var res = await extract(z, "resources.arsc", CAP.table, function (){ /* its size has a limit of its own */ }, tick); if (res) pick = table(res, spend); }
    catch (e){
      if (e.name === "NotReadableError" || e.say) throw e;
      refuse("The part that holds this app’s name and pictures is damaged or built in an unusual way, so this page can’t read it.");
    }

    // What guards a part of the app, if it isn't said there, is what guards the whole app. When
    // the text is kept elsewhere it can differ by phone, so this goes by every text it can be.
    function texts(a, all){
      if (!a) return all;
      var list = a.type === 1 ? pick.every(a.value) : [a], out = list.filter(function (x){ return x && x.type === 3; }).map(function (x){ return x.text; });
      return a.type === 3 ? out : out.concat(all, out.length < list.length ? [null] : []);   // null: something this page can't tell
    }
    var powers = new Set();
    (function look(el, all){
      var guard = texts(attr(el, "permission"), all);
      if (el.tag === "service" || el.tag === "receiver"){
        guard.forEach(function (g){
          if (g == null) complete = false;
          else if (POWERS.indexOf(g.slice(19)) >= 0 && g.indexOf("android.permission.") === 0) powers.add(g.slice(19));
        });
        el.kids.forEach(function (k){
          var says = texts(attr(k, "name"), []);
          if (says.indexOf("android.app.device_admin") >= 0) powers.add("BIND_DEVICE_ADMIN");
          if (says.indexOf(null) >= 0) complete = false;
        });
      }
      el.kids.forEach(function (k){ look(k, el === app ? guard : all); });
    })(app || { byId: new Map(), kids: [] }, []);

    function say(a, max){ try { return clean(string(a, pick), max); } catch (e){ return ""; } }
    function level(name){ var a = attr(sdk, name); return a && a.type === 3 ? clean(a.text, 40) : number(a) || 1; }
    // A name or version kept elsewhere can differ by phone too, and then there isn't one to show.
    var min = level("minSdkVersion"), varies = [];
    function one(a, what, max){
      if (a && a.type === 1 && new Set(pick.every(a.value, typeof min === "number" ? min : 1).map(function (x){ return string(x); })).size > 1){ varies.push(what); return ""; }
      return say(a && a.type === 1 ? pick.every(a.value, typeof min === "number" ? min : 1)[0] : a, max);
    }
    var icon = "";
    try {
      var art = app ? await drawing(z, pick, attr(app, "icon"), spend, 0) : "";
      if (art && art.length < 8 * MB) icon = "data:image/svg+xml;base64," + C.base64(new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 108 108">' + art + "</svg>"));
    } catch (e){ /* no icon is shown */ }
    var files = 0, unpacked = 0;
    z.list.forEach(function (e){ if (!/\/$/.test(e.name)){ files++; unpacked += e.size; } });
    return {
      zip: z, icon: icon, size: blob.size, files: files, unpacked: unpacked,
      name: one(attr(app, "label"), "name", 120), id: say(own.get("package")), version: one(attr(manifest, "versionName"), "version", 80), varies: varies,
      piece: say(own.get("split")),
      pieces: string(attr(manifest, "requiredSplitTypes"), pick) !== "" || !!(attr(manifest, "isSplitRequired") || {}).value
        || all(app, ["meta-data"]).some(function (k){ return say(attr(k, "name")) === "com.android.vending.splits.required" && !!(attr(k, "value") || {}).value; }),
      minSdk: min, targetSdk: level(attr(sdk, "targetSdkVersion") ? "targetSdkVersion" : "minSdkVersion"),
      permissions: Array.from(asks, function (x){ return { name: x[0], maxSdk: x[1] }; }), powers: Array.from(powers), complete: complete
    };
  }

  // ---------- Signatures ----------
  // Every kind Android has: v1 lists a hash of each file; v2, v3, and v3.1 hash the whole
  // APK in 1 MB pieces and sit in a block just before the ZIP's list of contents.
  // v3.2, new in Android 17, adds a second key of a kind this page can't check.
  var SCHEME = { 0x7109871a: "v2", 0xf05368c0: "v3", 0x1b93ad61: "v3.1" }, HYBRID = 0x70e1c89f;
  // Other things known to sit in that block: Google's own records, and a source stamp.
  var PADDING = 0x42726577, EXPECTED = [0x504b4453, 0x2146444e, 0x2b09189e, 0x6dff800d];
  // [hash, padded the PSS way]. The first byte of the number says which kind of key it needs.
  // The last three sign a hash this page doesn't compute, made for checking an app while it runs.
  // They always come beside another, so the signature itself is checked, and the hash is not.
  var ALGORITHM = { 0x0421: ["SHA-256"], 0x0423: ["SHA-256"], 0x0425: ["SHA-256"], 0x0101: ["SHA-256", true], 0x0102: ["SHA-512", true], 0x0103: ["SHA-256"], 0x0104: ["SHA-512"], 0x0201: ["SHA-256"], 0x0202: ["SHA-512"], 0x0301: ["SHA-256"] };
  var KEY = { 1: "1.2.840.113549.1.1.1", 2: "1.2.840.10045.2.1", 3: "1.2.840.10040.4.1" }, VERITY = { 0x0421: 1, 0x0423: 2, 0x0425: 3 };
  // Notes a signer leaves so that nobody can cut out the newer signature: v2 says there was
  // a v3, and v3 says there was a v3.1. The last two, in either, say there was a v3.2.
  var V3_STRIPPED = 0xbeeff00d, V31_STRIPPED = 0x559f8b02, V32_STRIPPED = [0xbf940529, 0x9f06b79c];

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

  // `from` on a signer is the first Android that goes by it. They differ after a key was replaced.
  async function signature(app, tick){
    var z = app.zip, out = { state: "unsigned", schemes: [], signers: [], loose: false, old: false }, sums = {}, checks = [], ids = new Map(), v3 = false, v31 = false, hybrid = false, ranges = { "v3": [], "v3.1": [] };
    tick = tick || function (){ /* nobody is watching */ };
    function add(cert, from){
      var known = out.signers.find(function (s){ return s.fingerprint === cert.fingerprint; });
      if (known) known.from = Math.max(known.from, from); else out.signers.push({ name: cert.name, fingerprint: cert.fingerprint, from: from });
    }
    var made = z.list.filter(function (e){ return /^META-INF\/[^/]+\.(RSA|DSA|EC)$/i.test(e.name); });

    var foot = z.dir >= 32 ? await read(z.blob, z.dir - 24, 24) : null;
    if (foot && bytes(foot.subarray(8)) === "APK Sig Block 42"){
      var size = view(foot).getUint32(0, true), at = z.dir - size - 8;
      need(view(foot).getUint32(4, true) === 0 && size >= 24 && size <= CAP.block && at >= 0, "bad signing block");
      var b = await read(z.blob, at, size - 16), d = view(b), p = 8;
      if (!same(b.subarray(0, 8), foot.subarray(0, 8))) checks.push(false);   // its size is there twice; Android skips the block if the two differ
      while (p < b.length){
        need(p + 12 <= b.length, "bad signing block");
        var len = d.getUint32(p, true), id = d.getUint32(p + 8, true), scheme = SCHEME[id], value = b.subarray(p + 12, p + 8 + len);
        need(d.getUint32(p + 4, true) === 0 && len >= 4 && p + 8 + len <= b.length, "bad signing block");
        p += 8 + len;
        if (scheme){
          if (ids.has(id)){ need(same(ids.get(id), value), "bad signing block"); continue; }   // WhatsApp has an exact copy of one
          ids.set(id, value); out.schemes.push(scheme);
          var signers = items(item(value, 0));
          if (item(value, 0).length + 4 !== value.length) out.loose = true;
          need(signers.length && signers.length <= CAP.signers, "bad signing block");
          for (var s of signers) checks.push(await checkBlock(s, scheme, at));
        } else if (id === HYBRID){ out.schemes.push("v3.2 (not checked)"); checks.push(null); hybrid = true; }
        else if (id === PADDING ? value.some(Boolean) : EXPECTED.indexOf(id) < 0 || value.length > CAP.beside) out.loose = true;
      }
    }
    if (ids.size){
      if ((v3 || ids.has(0x1b93ad61)) && !ids.has(0xf05368c0) || v31 && !ids.has(0x1b93ad61)) checks.push(false);
      if (ids.has(0xf05368c0) && !hybrid && !everyPhone()) checks.push(false);
      if (z.dirEnd !== z.end) checks.push(null);
      if (made.length && app.minSdk < 24) out.schemes.push("v1 (not checked)");   // only phones older than Android 7 use it
    } else if (made.length){
      out.schemes.push("v1");
      out.old = typeof app.targetSdk === "string" || app.targetSdk >= 30;
      await checkV1();
    }
    out.schemes.sort();
    out.signers.sort(function (a, b){ return b.from - a.from; });
    if (checks.length) out.state = checks.indexOf(false) >= 0 ? "changed" : checks.indexOf(null) >= 0 ? "unchecked" : "unchanged";
    return out;

    // From Android 9 on, a phone must find exactly one signer meant for it, or it refuses the
    // app. Android 13 looks in v3.1 first; older ones don't know it.
    function everyPhone(){
      var sdk = Math.max(28, typeof app.minSdk === "number" ? app.minSdk : CAP.newest), all = [], fit;
      for (var kind of ["v3", "v3.1"]){
        var list = ranges[kind].map(function (r){ return [kind === "v3" ? r[0] : Math.max(33, r[0]), r[1]]; }).filter(function (r){ return r[0] <= r[1]; }).sort(function (a, b){ return a[0] - b[0]; });
        if (list.some(function (r, i){ return i && r[0] <= list[i - 1][1]; })) return false;
        all = all.concat(list);
      }
      while (sdk <= 0x7fffffff){
        fit = all.find(function (r){ return r[0] <= sdk && sdk <= r[1]; });
        if (!fit) return false;
        sdk = fit[1] + 1;
      }
      return true;
    }

    async function checkBlock(s, scheme, at){                        // -> true, false, or null (can't be checked here)
      var signed = item(s, 0), q = 4 + signed.length, r = 0, from = 0, result = null, sure = true;
      var digests = items(item(signed, 0)).map(pair); r += 4 + item(signed, 0).length;
      var certs = items(item(signed, r)); r += 4 + item(signed, r).length;
      need(certs.length, "bad signing block");
      if (scheme !== "v2"){
        if (!same(signed.subarray(r, r + 8), s.subarray(q, q + 8))) return false;
        ranges[scheme].push([view(s).getUint32(q, true), view(s).getUint32(q + 4, true)]);
        from = Math.max(view(s).getUint32(q, true), scheme === "v3" ? 28 : 33); q += 8; r += 8;
      }
      if (r + 4 <= signed.length) items(item(signed, r)).map(pair).forEach(function (x){
        if (scheme === "v2" && x[0] === V3_STRIPPED && x[1].length >= 4 && view(x[1]).getUint32(0, true) === 3) v3 = true;
        if (scheme === "v3" && x[0] === V31_STRIPPED) v31 = true;
        if (V32_STRIPPED.indexOf(x[0]) >= 0){ checks.push(null); hybrid = true; }
      });
      var sigs = items(item(s, q)).map(pair); q += 4 + item(s, q).length;
      var key = item(s, q), cert = await C.certificate(certs[0]), type = C.oid(C.kids(C.kids(C.der(key))[0])[0]), want = new Map(digests);
      add(cert, from);
      if (q + 4 + key.length !== s.length) out.loose = true;
      if (!same(cert.key, key)) return false;
      if (want.size !== digests.length || sigs.map(function (g){ return g[0]; }).join() !== digests.map(function (g){ return g[0]; }).join()) return false;   // the two lists must match
      for (var g of sigs){
        var how = ALGORITHM[g[0]];
        if (!how){ sure = false; continue; }                         // Android may know this kind, and may go by it
        if (KEY[VERITY[g[0]] || g[0] >> 8] !== type) return false;
        if (item(g[1], 0).length + 4 !== g[1].length) out.loose = true;
        var ok = await C.verify(key, how[0], item(g[1], 0), signed, how[1]);
        if (ok === null){ sure = false; continue; }
        if (!ok) return false;
        if (VERITY[g[0]]) continue;
        if (!sums[how[0]]) sums[how[0]] = await contents(z, at, how[0], tick);
        if (!same(item(want.get(g[0]), 0), sums[how[0]])) return false;
        result = true;
      }
      return sure ? result : null;
    }

    // v1. The signature covers a list, the list holds a hash of every file, and so every file
    // has to be unpacked and hashed.
    async function checkV1(){
      var list = z.byName.get("META-INF/MANIFEST.MF"), work = 0, far = 0, covers = [], used = new Set(), spans = [], seen = new Set();
      // Called between any two steps: Clear stops the work here, and so does too much of it.
      function alive(n){ work += n || 0; need(work < CAP.unpacked, "the app unpacks past the limit"); tick(far); }
      async function get(e){ var u = await unpack(z, e, CAP.v1, alive); alive(u.length + e.packed); return u; }
      async function digest(kind, u){ return new Uint8Array(await root.crypto.subtle.digest(kind, u)); }
      need(z.twice.size === 0, "two files share a name");
      need(made.length <= CAP.signers, "too many signers");
      if (!list || view(await read(z.blob, 0, 4)).getUint32(0, true) !== 0x04034b50){ checks.push(false); return; }   // something else was put in front
      list = await get(list);
      var listed = sections(list), whole = {};
      for (var e of made){
        var sf = "META-INF/" + e.name.slice(9, e.name.lastIndexOf(".")).toUpperCase() + ".SF";
        sf = z.list.find(function (x){ return x.name.toUpperCase() === sf; });
        if (!sf){ out.loose = true; continue; }                      // half a signature: Android skips it
        used.add(e).add(sf);
        var p7 = C.pkcs7(await get(e)); sf = await get(sf);
        need(p7.signers.length, "nobody signed it");
        var says = sections(sf), h = strongest(says.main, "-digest-manifest"), fine = true;
        covers.push(says.map);
        for (var n of p7.signers){
          var who = await C.signer(p7, n, sf);
          add(who.cert, 0); alive();
          if (who.ok !== true){ checks.push(who.ok); fine = false; }
        }
        if (/\b(2|3|31)\b/.test(says.main.get("x-android-apk-signed") || "")) checks.push(false);   // a newer signature was here, and was removed
        if (!fine) continue;
        if (h && !whole[h.kind]) whole[h.kind] = await digest(h.kind, list);
        if (!h || !same(h.sum, whole[h.kind])){                      // the list may have grown since, for a second signer: check it line by line
          fine = says.map.size > 0;
          var top = strongest(says.main, "-digest-manifest-main-attributes");
          if (!top) out.loose = true;
          else if (!same(top.sum, await digest(top.kind, list.subarray(0, listed.end)))) fine = false;
          for (var x of says.map.keys()) if (!listed.map.has(x)) fine = false;
          for (x of listed.map){
            var part = says.map.get(x[0]), ph = part && strongest(part.set, "-digest");
            if (!fine || !ph || !same(ph.sum, await digest(ph.kind, list.subarray(x[1].from, x[1].to)))){ fine = false; break; }
            alive();
          }
        }
        checks.push(fine);
      }
      if (!used.size) checks.push(false);
      if (checks.indexOf(true) < 0 || checks.indexOf(false) >= 0) return;
      for (e of z.list){
        let name = e.name, line = listed.map.get(name), meta = /^META-INF\//.test(name), r;
        try { r = await place(z, e); } catch (err){ if (err.name === "NotReadableError") throw err; checks.push(false); return; }
        alive(); seen.add(name); spans.push([e.at, r[1], e]);
        // Tools leave a few bytes around each file, for dates and to line things up.
        var from = e.at + 30 + name.length, extra = r[0] - from;
        if (e.comment || e.beside > CAP.extra || extra > CAP.extra && (await read(z.blob, from, extra)).filter(Boolean).length > CAP.extra) out.loose = true;
        if (/\/$/.test(name)){ if (e.size || e.packed > 2) out.loose = true; continue; }   // a folder; packing nothing takes 2 bytes
        if (!meta && !(line && covers.every(function (c){ return c.has(name); }))){ checks.push(false); return; }   // added after signing
        if (!line){
          if (!used.has(e) && name !== "META-INF/MANIFEST.MF") out.loose = true;
          continue;
        }
        var sum = strongest(line.set, "-digest"), hash = sum && C.hasher(sum.kind), parts = [], got = 0, crc = -1;
        if (!sum){ checks.push(null); return; }
        var feed = function (u){ got += u.length; crc = crc32(crc, u); alive(u.length); if (hash) hash.add(u); else { need(got <= 64 * MB, "a part is too big"); parts.push(u); } };
        alive(e.packed);
        if (e.method === 8){
          // Packed data that won't unpack can't be what was signed.
          try { await inflate(z.blob.slice(r[0], r[1]), CAP.unpacked, feed); }
          catch (err){ if (err instanceof TypeError){ checks.push(false); return; } throw err; }
        } else for (var p = r[0]; p < r[1]; p += MB) feed(await read(z.blob, p, Math.min(MB, r[1] - p)));
        var is = hash ? hash.end() : await digest(sum.kind, await new Blob(parts).arrayBuffer());
        far = Math.min(1, far + (r[1] - r[0]) / z.blob.size); alive();
        if (!same(is, sum.sum) || got !== e.size || ~crc >>> 0 !== e.crc){ if (meta) out.loose = true; else { checks.push(false); return; } }
      }
      for (var gone of listed.map.keys()) if (!seen.has(gone) && !/^META-INF\/|\/$/.test(gone)){ checks.push(false); return; }   // removed after signing

      // What is left is outside every file, where this kind of signature doesn't reach.
      if (z.dirEnd !== z.end || z.blob.size !== z.end + 22) out.loose = true;
      spans.sort(function (a, b){ return a[0] - b[0]; }).push([z.dir, z.dir]);
      for (var k = 0, at = 0; k < spans.length; at = spans[k++][1]){
        need(spans[k][0] >= at, "two parts share the same bytes");
        if (spans[k][0] > at && !(k && await record(spans[k - 1][2], at, spans[k][0] - at))) out.loose = true;
        alive();
      }
    }
    // Some tools write a file's checksum and sizes once more, right after it.
    async function record(e, at, len){
      if (!(e.flags & 8) || len !== 12 && len !== 16) return false;
      var d = view(await read(z.blob, at, len)), p = len - 12;
      return (!p || d.getUint32(0, true) === 0x08074b50) && d.getUint32(p, true) === e.crc && d.getUint32(p + 4, true) === e.packed && d.getUint32(p + 8, true) === e.size;
    }
  }
  var CRC = Int32Array.from({ length: 256 }, function (_, n){ for (var k = 8; k; k--) n = n & 1 ? n >>> 1 ^ 0xedb88320 : n >>> 1; return n; });
  function crc32(c, u){ for (var i = 0; i < u.length; i++) c = c >>> 8 ^ CRC[(c ^ u[i]) & 255]; return c; }

  // The v1 lists: "Key: value" lines, wrapped at 72 bytes with a leading space, in sections
  // split by blank lines. Kept as bytes, like the names in the ZIP; a wrap can cut a letter in two.
  function sections(u){
    var s = bytes(u), p = 0, out = { main: null, map: new Map() }, set = new Map(), from = 0, key = "";
    function close(to){
      if (!out.main){ out.main = set; out.end = to; }
      else if (set.size){
        var name = set.get("name");
        need(name != null && out.map.size < 100000, "bad list of files");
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
  function strongest(set, suffix){
    for (var x of [["sha-512", "SHA-512"], ["sha-384", "SHA-384"], ["sha-256", "SHA-256"], ["sha1", "SHA-1"], ["sha-1", "SHA-1"]]){
      var v = set && set.get(x[0] + suffix);
      if (v){ try { return { kind: x[1], sum: Uint8Array.from(atob(v.trim()), function (c){ return c.charCodeAt(0); }) }; } catch (e){ return null; } }
    }
    return null;
  }

  root.APKCORE = { open: open, signature: signature };
})(typeof window !== "undefined" ? window : globalThis);
