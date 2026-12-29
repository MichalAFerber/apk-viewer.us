(function(){
  "use strict";
  var doc = document, root = doc.documentElement, body = doc.body;
  function id(x){ return doc.getElementById(x); }
  function el(tag, cls, text){ var e = doc.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }

  var empty     = id("empty");
  var exampleRow= id("exampleRow");
  var dataView  = id("dataView");
  var fileInput = id("fileInput");
  var overlay   = id("dropOverlay");
  var toastEl   = id("toast");
  var docTitle  = id("docTitle");
  var hoverZone = id("hoverZone");
  var bgPicker  = id("bgPicker");
  var themeColor= id("themeColor");
  var footerEl  = id("footer");
  var topbar    = doc.querySelector(".topbar");
  var brandIcon = id("brandIcon");

  var favLink = doc.querySelector('link[rel="icon"]');
  if (brandIcon && favLink) brandIcon.src = favLink.href;

  var BASE_TITLE = "APK Viewer";

  var currentName = "", turn = 0;
  var toastTimer = null;

  // Accepted file types (this viewer only).
  var ACCEPT_EXT = { apk:1 };

  // ---------- Family router data (§6.10) — shared across the whole family ----------
      /* FV-MAP-START — generated from family-map.json (canonical); deep-equality enforced by the harness */
    var FAMILY = {
      apk:      { domain:"apk-viewer.us"       , label:"APK Viewer"       , kind:"an Android app" },
      audio:    { domain:"audio-viewer.us"     , label:"Audio Viewer"     , kind:"an audio file" },
      cert:     { domain:"cert-viewer.us"      , label:"Cert Viewer"      , kind:"a certificate" },
      data:     { domain:"data-viewer.us"      , label:"Data Viewer"      , kind:"a data file" },
      dmg:      { domain:"dmg-viewer.us"       , label:"DMG Viewer"       , kind:"a Mac disk image" },
      docx:     { domain:"docx-viewer.us"      , label:"DOCX Viewer"      , kind:"a Word document" },
      eml:      { domain:"eml-viewer.us"       , label:"EML Viewer"       , kind:"an email file" },
      epub:     { domain:"epub-viewer.us"      , label:"EPUB Viewer"      , kind:"an e-book" },
      exe:      { domain:"exe-viewer.us"       , label:"EXE Viewer"       , kind:"a Windows program" },
      html:     { domain:"html-viewer.us"      , label:"HTML Viewer"      , kind:"a web or source-code file" },
      image:    { domain:"image-viewer.us"     , label:"Image Viewer"     , kind:"an image" },
      log:      { domain:"log-viewer.us"       , label:"Log Viewer"       , kind:"a log file" },
      markdown: { domain:"markdown-viewer.us"  , label:"Markdown Viewer"  , kind:"a Markdown or text file" },
      pdf:      { domain:"pdf-viewer.us"       , label:"PDF Viewer"       , kind:"a PDF" },
      pptx:     { domain:"pptx-viewer.us"      , label:"PPTX Viewer"      , kind:"a presentation" },
      pub:      { domain:"pub-viewer.us"       , label:"PUB Viewer"       , kind:"a Publisher file" },
      sheets:   { domain:"sheets-viewer.us"    , label:"Sheets Viewer"    , kind:"a spreadsheet" },
      video:    { domain:"video-viewer.us"     , label:"Video Viewer"     , kind:"a video" }
    };
    var FAMILY_HUB = "file-viewer.us";
    var FAMILY_NAMES = {"robots.txt":"html"};
    var FAMILY_MAP = {
      // apk
      apk:"apk",
      // dmg
      dmg:"dmg",
      // exe
      exe:"exe", dll:"exe",
      // sheets
      "123":"sheets", xlsx:"sheets", xlsm:"sheets", xlsb:"sheets", xls:"sheets", xlt:"sheets", xltx:"sheets", xltm:"sheets",
      xlam:"sheets", ods:"sheets", fods:"sheets", dif:"sheets", prn:"sheets", dbf:"sheets", numbers:"sheets", xlml:"sheets",
      wk1:"sheets", wk3:"sheets", wks:"sheets", et:"sheets", uos:"sheets",
      // cert
      pem:"cert", crt:"cert", cer:"cert", der:"cert", csr:"cert", cert:"cert", p7b:"cert", p12:"cert",
      pfx:"cert",
      // data
      json:"data", jsonc:"data", json5:"data", jsonld:"data", ndjson:"data", yaml:"data", yml:"data", toml:"data",
      csv:"data", tsv:"data", xml:"data", rss:"data", atom:"data", graphql:"data", gql:"data",
      // docx
      docx:"docx", docm:"docx", dotx:"docx", dotm:"docx", doc:"docx", dot:"docx", rtf:"docx", odt:"docx",
      // eml
      eml:"eml", mbox:"eml", emlx:"eml", msg:"eml",
      // epub
      epub:"epub",
      // html
      html:"html", htm:"html", xhtml:"html", xht:"html", shtml:"html", shtm:"html", stm:"html", hta:"html",
      mhtml:"html", mht:"html", css:"html", scss:"html", sass:"html", less:"html", styl:"html", pcss:"html",
      postcss:"html", js:"html", mjs:"html", cjs:"html", jsx:"html", ts:"html", mts:"html", cts:"html",
      tsx:"html", coffee:"html", htaccess:"html", htpasswd:"html", env:"html", ini:"html", conf:"html", webmanifest:"html",
      map:"html", php:"html", phtml:"html", asp:"html", aspx:"html", ascx:"html", cshtml:"html", vbhtml:"html",
      jsp:"html", jspx:"html", cfm:"html", erb:"html", rhtml:"html", ejs:"html", hbs:"html", handlebars:"html",
      mustache:"html", njk:"html", liquid:"html", jinja:"html", j2:"html", twig:"html", pug:"html", jade:"html",
      haml:"html", slim:"html", vue:"html", svelte:"html", astro:"html",
      // image
      png:"image", jpg:"image", jpeg:"image", jpe:"image", jfif:"image", gif:"image", webp:"image", avif:"image",
      svg:"image", svgz:"image", bmp:"image", dib:"image", ico:"image", cur:"image", tif:"image", tiff:"image",
      tga:"image", targa:"image", icb:"image", vda:"image", vst:"image", qoi:"image", pcx:"image", ppm:"image",
      pgm:"image", pbm:"image", pnm:"image", pam:"image", ff:"image", dds:"image", heic:"image", heif:"image",
      jxl:"image", psd:"image",
      // log
      log:"log", out:"log", err:"log", trace:"log", syslog:"log",
      // markdown
      md:"markdown", markdown:"markdown", mdx:"markdown", txt:"markdown", rst:"markdown", adoc:"markdown",
      // pdf
      pdf:"pdf",
      // pptx
      pptx:"pptx", pptm:"pptx", ppsx:"pptx", ppsm:"pptx", potx:"pptx", potm:"pptx", ppt:"pptx",
      // pub
      pub:"pub",
      // audio
      mp3:"audio", wav:"audio", flac:"audio", m4a:"audio", aac:"audio", ogg:"audio", oga:"audio", opus:"audio",
      weba:"audio", mka:"audio", aif:"audio", aiff:"audio", wma:"audio", mid:"audio", midi:"audio",
      // video
      webm:"video", mp4:"video", m4v:"video", ogv:"video", mov:"video", mkv:"video", avi:"video", wmv:"video"
    };
    /* FV-MAP-END */
  var FAMILY_ORIGINS = Object.keys(FAMILY).map(function (k) { return "https://" + FAMILY[k].domain; })
    .concat("https://" + FAMILY_HUB);
  var DOMAIN = "apk-viewer.us";
  var clean = SIGNCORE.clean;
  // The name of a file or in a link. A stranger can choose it, so it is cleaned and kept short.
  function short(name){ return clean(name, 100); }

  function extOf(name){ var m = /\.([a-z0-9_]+)$/i.exec(name || ""); return m ? m[1].toLowerCase() : ""; }
  function isAccepted(name){
    if (!name) return true;
    var base = String(name).toLowerCase().split("/").pop().split("\\").pop();
    return ACCEPT_EXT[extOf(base)] === 1;
  }
  function toast(msg){
    toastEl.textContent = msg; toastEl.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function(){ toastEl.classList.remove("show"); }, 2200);
  }

  // ---------- Building blocks. File text goes in by textContent only, never as HTML ----------
  function kv(label, value, mono){
    if (value == null || value === "") return null;
    var row = el("div", "cv-row");
    var cell = el("span", "cv-v" + (mono ? " mono" : ""));
    String(value).split(/(?<=[a-z][./])/i).forEach(function(part, i){ if (i) cell.appendChild(el("wbr")); cell.append(part); });   // break a long name after a dot first
    row.append(el("span", "cv-k", label), cell);
    return row;
  }
  function section(title){
    var s = el("section", "cert-sec");
    s.appendChild(el("h2", "cert-sec-h", title));
    for (var i = 1; i < arguments.length; i++) if (arguments[i]) s.appendChild(arguments[i]);
    return s;
  }
  function note(text){ return text ? el("p", "fx-note", text) : null; }
  function count(n, one, many){ return n.toLocaleString("en-US") + " " + (n === 1 ? one : many); }
  function ask(title, text){ var r = el("div", "fx-ask"); r.append(el("b", "", title), el("span", "", text)); return r; }
  function size(n){
    return n < 1000 ? n + " bytes" : n < 1e6 ? Math.round(n / 1000) + " KB" : n < 1e9 ? (n / 1e6).toFixed(1) + " MB" : (n / 1e9).toFixed(1) + " GB";
  }

  // The part of a version that looks like one: "1.4.2" from "Release 1.4.2 (beta)". The rest is
  // whatever the maker typed, and next to the badge it could pass for this page's own words.
  function version(text){
    var m = /^(?:(?:release|version|ver\.?|v\.?)\s*)?(\d{1,10}(?:\.\d{1,10}){0,5}(?:[-.]?(?:alpha|beta|rc|dev|pre|[a-z])\.?\d{0,4})?)(?!\.?\w)/i.exec((text || "").replace(/\s*,\s*/g, "."));
    return m ? "Version " + m[1] + " · " : "";
  }

  // ---------- The badge ----------
  // Gray, never green: a match proves the file is unchanged, and says nothing about whether
  // it is safe or who really made it. Red only for a file that was changed after signing.
  var BADGE = {
    checking: "Checking the signature…", unchanged: "Unchanged since signed", changed: "Changed after signing",
    unsigned: "Not signed", unchecked: "Signature not checked"
  };
  function setBadge(state, part){
    var b = id("badge");
    b.className = "cert-badge " + (state === "changed" ? "bad" : "na");
    b.textContent = BADGE[state] + (part ? " " + part : "");
  }

  // ---------- The page for one file ----------
  function summary(facts, line){
    var box = el("div", "cert-summary"), head = el("div", "fx-top"), words = el("div", "fx-words");
    if (facts.icon){ var img = el("img"); img.alt = ""; img.src = facts.icon; img.addEventListener("error", function(){ img.remove(); }); head.appendChild(img); }
    words.append(el("h1", "cert-cn", facts.title), el("div", "cert-subline", line));
    head.appendChild(words);
    var badge = el("span", "cert-badge na"); badge.id = "badge"; badge.setAttribute("role", "status");
    box.append(head, badge);
    return box;
  }

  // Android's version numbers, by the number apps use.
  var ANDROID = ["", "1.0", "1.1", "1.5", "1.6", "2.0", "2.0", "2.1", "2.2", "2.3", "2.3", "3.0", "3.1", "3.2", "4.0", "4.0", "4.1", "4.2", "4.3", "4.4", "4.4",
    "5", "5.1", "6", "7", "7.1", "8", "8.1", "9", "10", "11", "12", "12L", "13", "14", "15", "16", "17"];
  function android(sdk){ return ANDROID[sdk] ? "Android " + ANDROID[sdk] : "Android (level " + sdk + ")"; }

  // What Android's sensitive permissions mean, in plain words: every one that makes Android
  // ask the person, or sends them to a settings page. Checked against Android 17's list.
  // [title, meaning, permissions, skip if this title is already shown and covers as many phones]
  var ASKS = [
    ["All files", "Read and change every file on the phone", ["MANAGE_EXTERNAL_STORAGE"]],
    ["Read text messages", "Read your text messages, codes included", ["READ_SMS", "RECEIVE_SMS", "RECEIVE_MMS", "RECEIVE_WAP_PUSH"]],
    ["Send text messages", "Send texts, which can cost money", ["SEND_SMS"]],
    ["Make calls", "Call numbers, which can cost money", ["CALL_PHONE", "USE_SIP"]],
    ["Answer calls", "Pick up phone calls for you", ["ANSWER_PHONE_CALLS", "ACCEPT_HANDOVER"]],
    ["Call history", "See who you called and who called you", ["READ_CALL_LOG", "WRITE_CALL_LOG", "PROCESS_OUTGOING_CALLS"]],
    ["Phone number", "See your phone number and when you are on a call", ["READ_PHONE_STATE", "READ_PHONE_NUMBERS"]],
    ["Voicemail", "Add messages to your voicemail", ["com.android.voicemail.permission.ADD_VOICEMAIL"]],
    ["Contacts", "Read or change your contacts", ["READ_CONTACTS", "WRITE_CONTACTS"]],
    ["Accounts", "See which accounts are on the phone", ["GET_ACCOUNTS"]],
    ["Calendar", "Read or change your calendar", ["READ_CALENDAR", "WRITE_CALENDAR"]],
    ["Microphone", "Record sound", ["RECORD_AUDIO"]],
    ["Camera", "Take pictures and video", ["CAMERA"]],
    ["Exact location", "Know exactly where you are", ["ACCESS_FINE_LOCATION"]],
    ["Rough location", "Know the area you are in", ["ACCESS_COARSE_LOCATION"], "Exact location"],
    ["Location at any time", "Know where you are when the app is closed", ["ACCESS_BACKGROUND_LOCATION"]],
    ["Photos and videos", "See your photos and videos", ["READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "READ_MEDIA_VISUAL_USER_SELECTED"], "All files"],
    ["Photo locations", "See where your photos were taken", ["ACCESS_MEDIA_LOCATION"]],
    ["Music", "See your music and other sound files", ["READ_MEDIA_AUDIO"], "All files"],
    ["Shared files", "Read or change photos, downloads, and other shared files", ["READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE"], "All files"],
    ["Health data", "Read or change heart rate and other health data", ["BODY_SENSORS", "BODY_SENSORS_BACKGROUND", "health."]],
    ["Movement", "Know when you walk, ride, or drive", ["ACTIVITY_RECOGNITION"]],
    ["Install apps", "Ask to install other apps", ["REQUEST_INSTALL_PACKAGES"]],
    ["See your apps", "List every app on the phone", ["QUERY_ALL_PACKAGES"]],
    ["App use", "See which apps you use and when", ["PACKAGE_USAGE_STATS"]],
    ["Cover other apps", "Show things on top of other apps", ["SYSTEM_ALERT_WINDOW"]],
    ["Nearby devices", "Find and connect to Bluetooth devices", ["BLUETOOTH_SCAN", "BLUETOOTH_CONNECT", "BLUETOOTH_ADVERTISE", "UWB_RANGING", "RANGING"]],
    ["Wi-Fi devices", "Find and connect to devices on your Wi-Fi", ["ACCESS_LOCAL_NETWORK", "NEARBY_WIFI_DEVICES"]],
    ["Notifications", "Send you notifications", ["POST_NOTIFICATIONS"]],
    ["Phone settings", "Change system settings", ["WRITE_SETTINGS"]]
  ];
  // Bigger powers that aren't permissions. A person turns each one on in Android's settings.
  var POWERS = {
    BIND_ACCESSIBILITY_SERVICE: ["Accessibility", "See your screen and tap for you, if you turn it on"],
    BIND_DEVICE_ADMIN: ["Device admin", "Lock or erase the phone, if you turn it on"],
    BIND_NOTIFICATION_LISTENER_SERVICE: ["Read notifications", "Read every notification, if you turn it on"],
    BIND_VPN_SERVICE: ["VPN", "Send all your internet traffic through itself, if you turn it on"],
    BIND_INPUT_METHOD: ["Keyboard", "See what you type with it, if you turn it on"]
  };
  function permissions(f){
    var box = section("What it can ask for"), shown = new Map(), list = f.permissions, rest = list.slice();
    if (!f.complete) box.appendChild(note("This file names permissions in a place this page doesn’t know, so this list may not be complete."));
    f.powers.forEach(function(p){ box.appendChild(ask(POWERS[p][0], POWERS[p][1])); });
    ASKS.forEach(function(a){
      var mine = rest.filter(function(p){
        var name = p.name.replace(/^android\.permission\./, "");
        return a[2].some(function(x){ return x === p.name || name !== p.name && (x === name || /\.$/.test(x) && name.indexOf(x) === 0); });
      });
      if (!mine.length) return;
      // Some requests are only for old phones, and the app says so.
      var last = Math.max.apply(null, mine.map(function(p){ return p.maxSdk || Infinity; }));
      if (shown.get(a[3]) >= last) return;
      box.appendChild(ask(a[0], a[1] + (last < Infinity ? ", on " + android(last) + " and older" : "")));
      shown.set(a[0], last);
      rest = rest.filter(function(p){ return mine.indexOf(p) < 0; });
    });
    if (!list.length && !f.powers.length) box.appendChild(note(f.piece ? "This page found no requests in this piece. Look in the main one." : "This page found no requests in this file."));
    if (rest.length){
      var more = el("details", "fx-more"), names = el("ul", "fx-list");
      more.appendChild(el("summary", "", shown.size || f.powers.length ? "Plus " + rest.length + " more, listed by name." : rest.length + ", listed by name."));
      rest.slice(0, 2000).forEach(function(p){ names.appendChild(el("li", "", p.name)); });
      if (rest.length > 2000) names.appendChild(el("li", "", "And " + (rest.length - 2000) + " more, not shown here."));
      more.appendChild(names); box.appendChild(more);
    }
    return box;
  }
  function render(f){
    f.title = f.name || f.id || "Android app";
    var grid = el("div", "cert-grid"), signed = section("Signed by"), ver = version(f.version);
    signed.id = "signedBy"; signed.appendChild(note("Checking…"));
    dataView.textContent = "";
    dataView.append(summary(f, ver + (f.piece ? "One piece of an Android app" : "Android app")), grid);
    grid.appendChild(permissions(f));
    grid.append(signed, section("App",
      kv("Name", f.varies.indexOf("name") >= 0 ? "Couldn’t tell. It isn’t the same on every phone." : ""),
      kv("Package", f.id),
      kv("Version", f.varies.indexOf("version") >= 0 ? "Couldn’t tell. It isn’t the same on every phone." : ver === "Version " + f.version + " · " ? "" : f.version),
      kv("Needs", f.piece ? "" : typeof f.minSdk === "string" ? "A test version of Android (" + f.minSdk + ")" : f.minSdk > 1 ? android(f.minSdk) + " or newer" : "Any Android version"),
      kv("File size", size(f.size)),
      kv("Contains", count(f.files, "file", "files") + ", " + size(f.unpacked) + " unpacked"),
      note(f.piece ? "This app comes in several files. Its name, and the rest of what it can ask for, are in the main one, often called base.apk."
        : f.pieces ? "This app comes in several files. This is the main one, and it may not install without the others." : "")));
  }
  var NOTE = {
    unchanged: "Android app makers write their own name here. Nobody checks it. Compare the fingerprint with the one the maker publishes. A signature doesn’t say what the app does.",
    changed: "This file was changed after it was signed. Don’t install it. Get a new copy from its maker.",
    unsigned: "Nobody signed this app. Android won’t install it like this.",
    unchecked: "This page couldn’t check the signature. It may be damaged, or of a kind this page doesn’t know."
  };
  function renderSignature(sig){
    var box = section("Signed by");
    box.id = "signedBy";
    // After a maker's key is replaced, newer phones go by one signer and older phones by another.
    var several = new Set(sig.signers.map(function(s){ return s.from; })).size > 1;
    sig.signers.forEach(function(s, i){                             // newest first
      var newer = sig.signers.slice(0, i).filter(function(x){ return x.from > s.from; }).pop();
      if (several) box.appendChild(kv("Used on", newer ? "Older than " + android(newer.from) : android(s.from) + " and newer"));
      box.append(kv("Name given", s.name || "None"), kv("Fingerprint", s.fingerprint.match(/.{4}/g).join(" "), true));
    });
    if (sig.schemes && sig.schemes.length) box.appendChild(kv("Signing", sig.schemes.join(", ")));
    box.appendChild(note(NOTE[sig.state]));
    if (several) box.appendChild(note("Newer phones see a different signer than older ones. This page didn’t check that the old one approved the new one."));
    if (sig.old && sig.state === "unchanged") box.appendChild(note("Phones with Android 11 or newer won’t install this app, because it’s signed only in the oldest way."));
    if (sig.loose && sig.state === "unchanged") box.appendChild(note("The signature doesn’t cover all of this file. Some makers use the rest to count downloads."));
    id("signedBy").replaceWith(box);
  }

  // The example. We made it up: there is no such app, maker, or file, and nothing to download.
  var EXAMPLE = {
    facts: {
      icon: "data:image/svg+xml," + encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" fill="#fde68a"/><path d="M32 54V30" stroke="#15803d" stroke-width="5" stroke-linecap="round"/><path d="M32 40c-12 0-16-7-16-15 10 0 16 5 16 15zM32 32c0-10 6-17 17-17 0 11-6 17-17 17z" fill="#22c55e"/></svg>'),
      size: 8412160, files: 412, unpacked: 15231044, name: "Garden Diary", id: "example.garden.diary", version: "1.4", piece: "", pieces: false, minSdk: 26,
      permissions: ["CAMERA", "READ_MEDIA_IMAGES", "ACCESS_COARSE_LOCATION", "POST_NOTIFICATIONS", "INTERNET", "ACCESS_NETWORK_STATE", "VIBRATE"]
        .map(function(p){ return { name: "android.permission." + p, maxSdk: null }; }),
      powers: [], complete: true, varies: []
    },
    signature: { state: "unchanged", schemes: ["v2", "v3"], loose: false, signers: [{ name: "Example Garden Club", fingerprint: "0123456789abcdef".repeat(4) }] }
  };

  // Shows a page as text, one fact to a line, for the Copy button.
  function asText(){
    var out = [];
    dataView.querySelectorAll(".cert-cn, .cert-subline, .cert-badge, .fx-example, .cert-sec-h, .cv-row, .fx-ask, .cert-chips, .fx-list li, .fx-note").forEach(function(n){
      if (n.matches(".cert-sec-h")) out.push("");
      out.push(n.matches(".cv-row, .fx-ask") ? n.firstChild.textContent + ": " + n.lastChild.textContent
        : n.matches(".cert-chips") ? Array.from(n.children, function(c){ return c.textContent; }).join(", ") : n.textContent);
    });
    return out.join("\n");
  }

  // Put the loaded file's name in the address (#name=), so a bookmarked or shared link says
  // what was being viewed. It goes after the "#" because a browser never sends that part to
  // the server. The name becomes a stranger's words again the moment it is read back (see the
  // on-load block near the bottom of this script), and that path must stay textContent-only.
  function syncLinkName(name){
    history.replaceState(null, "", location.pathname + location.search + (name ? "#name=" + encodeURIComponent(short(name)) : ""));
  }

  function startView(name){
    currentName = name;
    empty.hidden = true; exampleRow.hidden = true;
    docTitle.textContent = short(name) || BASE_TITLE;
    doc.title = short(name) ? short(name) + " — " + BASE_TITLE : BASE_TITLE;
    body.classList.add("viewing");
    dataView.hidden = false; dataView.textContent = ""; dataView.scrollTop = 0;
    dataView.focus({ preventScroll: true });
    revealHeader();
  }
  function notice(title, message){
    var box = el("div", "cert-notice");
    box.append(el("h1", "cert-notice-title", title), el("p", "", message));
    dataView.textContent = ""; dataView.appendChild(box);
  }
  // This page unpacks and checks files with parts of the browser that arrived in 2023.
  function canRead(){
    try { new DecompressionStream("deflate-raw"); return !!window.crypto.subtle; } catch (e){ return false; }
  }
  async function show(file){
    var mine = ++turn, facts, sig, last = 0;                          // a newer file, or Clear, makes this one stale
    syncLinkName(file.name);
    startView(file.name || "");
    if (!canRead()){ notice("This browser is too old", "It can’t unpack this kind of file. Update it, or try another browser."); return; }
    try { facts = await APKCORE.open(file, function(){ if (mine !== turn) throw new Error("stale"); }); }
    catch (e){
      if (mine === turn) notice("Can’t show this file", e.say || (e.name === "NotReadableError" ? "The file was moved or changed. Choose it again." : "Part of this file is damaged, so this page can’t read it."));
      return;
    }
    if (mine !== turn) return;
    render(facts); setBadge("checking");
    try {
      sig = await APKCORE.signature(facts, function(part){
        if (mine !== turn) throw new Error("stale");
        var now = Math.floor(part * 10) * 10;
        if (facts.size > 5e7 && now > last && now < 100){ last = now; setBadge("checking", now + "%"); }
      });
    } catch (e){ sig = { state: "unchecked", signers: [] }; }
    if (mine !== turn) return;
    setBadge(sig.state); renderSignature(sig);
  }
  function showExample(){
    turn++;
    syncLinkName("");
    startView("Example");
    render(EXAMPLE.facts); setBadge(EXAMPLE.signature.state); renderSignature(EXAMPLE.signature);
    dataView.prepend(el("p", "fx-example", "This is a made-up example. There is no such app."));
  }
  function readFile(file){
    if (!file) return;
    if (!isAccepted(file.name)){ if (!familyRoute(file)) toast("“" + short(file.name) + "” isn’t an APK file"); return; }
    show(file);
  }
  function clearAll(){
    var viewing = body.classList.contains("viewing");
    turn++; currentName = "";
    syncLinkName("");
    dataView.hidden = true; dataView.textContent = "";
    empty.hidden = false; exampleRow.hidden = false;
    docTitle.textContent = BASE_TITLE; doc.title = BASE_TITLE;
    body.classList.remove("viewing", "hdr-hidden");
    clearTimeout(hdrIdleTimer);
    if (viewing) empty.focus({ preventScroll: true });
  }

  function openDialog(){ fileInput.click(); }

  fileInput.addEventListener("change", function(e){ var f = e.target.files && e.target.files[0]; if (f) readFile(f); fileInput.value = ""; });
  id("btnCopy").addEventListener("click", function(){
    if (dataView.hidden){ toast("Nothing to copy yet"); return; }
    var t = asText();
    if (navigator.clipboard && navigator.clipboard.writeText){ navigator.clipboard.writeText(t).then(function(){ toast("Details copied"); }, function(){ fallbackCopy(t); }); }
    else fallbackCopy(t);
  });
  function fallbackCopy(text){
    var ta = doc.createElement("textarea"); ta.value = text; ta.setAttribute("readonly","");
    ta.style.position = "fixed"; ta.style.opacity = "0"; doc.body.appendChild(ta); ta.select();
    try { doc.execCommand("copy"); toast("Details copied"); } catch (err){ toast("Copy not supported"); }
    doc.body.removeChild(ta);
  }
  id("btnClear").addEventListener("click", clearAll);
  id("btnExample").addEventListener("click", showExample);
  empty.addEventListener("click", openDialog);
  empty.addEventListener("keydown", function(e){ if (e.key === "Enter" || e.key === " "){ e.preventDefault(); openDialog(); } });

  // ---------- Header: auto-hides after 3s (collapses to a handle) while a file is open; ----------
  // ---------- hover, touch, scroll-up, or the Tab key brings it back. ------------
  var HDR_IDLE_MS = 3000, HDR_THRESH = 6, hdrIdleTimer = null;
  var lastPos = { win:0, data:0 };
  function showHeader(){ body.classList.remove("hdr-hidden"); }
  function hideHeader(){ if (body.classList.contains("viewing")) body.classList.add("hdr-hidden"); }
  function armIdleHide(){ clearTimeout(hdrIdleTimer); hdrIdleTimer = setTimeout(function(){ if (!topbar.contains(doc.activeElement) || !doc.activeElement.matches(":focus-visible")) hideHeader(); }, HDR_IDLE_MS); }
  function revealHeader(){ showHeader(); armIdleHide(); }
  function onScroll(k, pos){
    if (!body.classList.contains("viewing")) return;
    var d = pos - lastPos[k]; lastPos[k] = pos;
    if (d > HDR_THRESH){ hideHeader(); }
    else if (d < -HDR_THRESH){ revealHeader(); }
  }
  window.addEventListener("scroll", function(){ onScroll("win", window.pageYOffset || root.scrollTop || 0); }, { passive:true });
  dataView.addEventListener("scroll", function(){ onScroll("data", dataView.scrollTop); }, { passive:true });
  hoverZone.addEventListener("mouseenter", revealHeader);
  hoverZone.addEventListener("click", revealHeader);
  hoverZone.addEventListener("touchstart", function(){ revealHeader(); }, { passive:true });
  topbar.addEventListener("mouseenter", function(){ showHeader(); clearTimeout(hdrIdleTimer); });
  topbar.addEventListener("mouseleave", function(){ armIdleHide(); });
  // Keyboard: a focused button must not sit in a hidden header.
  topbar.addEventListener("focusin", function(){ showHeader(); clearTimeout(hdrIdleTimer); });
  topbar.addEventListener("focusout", function(){ if (body.classList.contains("viewing")) armIdleHide(); });
  function measureHeader(){ root.style.setProperty("--hdr-h", (topbar ? topbar.offsetHeight : 56) + "px"); }
  measureHeader(); window.addEventListener("resize", measureHeader);
  id("btnHideFooter").addEventListener("click", function(){ if (footerEl) footerEl.hidden = true; });

  // ---------- Hamburger flyout nav ----------
  var btnMenu = id("btnMenu"), navBackdrop = id("navBackdrop");
  function setNav(open){
    var was = body.classList.contains("nav-open");
    body.classList.toggle("nav-open", open); btnMenu.setAttribute("aria-expanded", open ? "true" : "false");
    id("main").inert = open; topbar.inert = open; footerEl.inert = open; doc.querySelector(".skip").inert = open; id("navPanel").inert = !open;       // Tab stays in the open menu, and out of a closed one
    if (open) id("navPanel").querySelector("a").focus(); else if (was) btnMenu.focus();
  }
  btnMenu.addEventListener("click", function(){ setNav(!body.classList.contains("nav-open")); });
  navBackdrop.addEventListener("click", function(){ setNav(false); });
  doc.addEventListener("keydown", function(e){
    if (!id("routeCard").hidden){                    // family-router card is modal (§6.10)
      if (e.key === "Escape"){ hideRouteCard(); return; }
      if (e.key === "Tab"){                          // Tab/Shift+Tab cycle the two buttons
        e.preventDefault();
        var go = id("routeGo"), no = id("routeDismiss");
        (doc.activeElement === go || go.disabled ? no : go).focus();
      }
      return;
    }
    if (e.key === "Escape") setNav(false);
  });

  // ---------- Background color (remembered) ----------
  function setCookie(name, val){ doc.cookie = name + "=" + encodeURIComponent(val) + "; max-age=31536000; path=/; SameSite=Lax"; }
  function getCookie(name){ var m = doc.cookie.match("(?:^|; )" + name.replace(/([.*+?^${}()|[\]\\])/g, "\\$1") + "=([^;]*)"); return m ? decodeURIComponent(m[1]) : null; }
  function hexToRgb(h){ h = h.replace("#",""); if (h.length===3) h = h.charAt(0)+h.charAt(0)+h.charAt(1)+h.charAt(1)+h.charAt(2)+h.charAt(2); var n = parseInt(h,16); return { r:(n>>16)&255, g:(n>>8)&255, b:n&255 }; }
  function srgb(c){ c/=255; return c<=0.03928 ? c/12.92 : Math.pow((c+0.055)/1.055, 2.4); }
  function luminance(rgb){ return 0.2126*srgb(rgb.r) + 0.7152*srgb(rgb.g) + 0.0722*srgb(rgb.b); }
  function mix(a, b, t){ return "rgb(" + Math.round(a.r+(b.r-a.r)*t) + "," + Math.round(a.g+(b.g-a.g)*t) + "," + Math.round(a.b+(b.b-a.b)*t) + ")"; }
  function rgbStr(c){ return "rgb(" + c.r + "," + c.g + "," + c.b + ")"; }
  function applyColor(hex){
    if (!/^#([0-9a-f]{3}|[0-9a-f]{6})$/i.test(hex)) hex = "#ffffff";
    var bg = hexToRgb(hex);
    var lightText = luminance(bg) <= 0.179;
    var text = lightText ? { r:240, g:243, b:246 } : { r:31, g:35, b:40 };
    var accentHex = lightText ? "#8b93ff" : "#4f46e5";
    var ac = hexToRgb(accentHex), s = root.style;
    s.setProperty("--bg", hex); s.setProperty("--surface", hex);
    s.setProperty("--text", rgbStr(text));
    s.setProperty("--muted", mix(bg, text, 0.62)); s.setProperty("--border", mix(bg, text, 0.24));
    s.setProperty("--border-soft", mix(bg, text, 0.13));
    s.setProperty("--hover", mix(bg, text, 0.10)); s.setProperty("--accent", accentHex);
    s.setProperty("--accent-contrast", lightText ? "#0d1117" : "#ffffff");
    s.setProperty("--overlay", "rgba(" + ac.r + "," + ac.g + "," + ac.b + ",0.12)");
    s.setProperty("--shadow", lightText ? "rgba(0,0,0,0.6)" : "rgba(0,0,0,0.12)");
    s.setProperty("--header-bg", "rgba(" + bg.r + "," + bg.g + "," + bg.b + ",0.9)");
    s.colorScheme = lightText ? "dark" : "light";
    themeColor.setAttribute("content", hex);
  }
  function isHex6(v){ return /^#([0-9a-f]{6})$/i.test(v || ""); }
  function saveColor(val){ setCookie("mykk-bg", val); try { localStorage.setItem("mykk-bg", val); } catch (e) { /* private mode; the cookie above is the fallback */ } }
  function loadColor(){ var v = getCookie("mykk-bg"); if (!isHex6(v)) { try { v = localStorage.getItem("mykk-bg"); } catch (e) { v = null; } } return isHex6(v) ? v : ((window.matchMedia && matchMedia("(prefers-color-scheme: dark)").matches) ? "#0d1117" : "#ffffff"); }
  var saved = loadColor(); bgPicker.value = saved; applyColor(saved);
  bgPicker.addEventListener("input", function(){ applyColor(bgPicker.value); saveColor(bgPicker.value); syncThemeToggle(); });
  var themeToggle=document.getElementById("themeToggle"),themeIconSun=document.getElementById("themeIconSun"),themeIconMoon=document.getElementById("themeIconMoon");
  function isDarkBg(){ try { return luminance(hexToRgb(bgPicker.value)) <= 0.179; } catch(e){ return false; } }
  function syncThemeToggle(){ if(!themeToggle) return; var dark=isDarkBg(); themeToggle.setAttribute("aria-pressed", dark?"true":"false"); themeToggle.setAttribute("aria-label", dark?"Switch to light theme":"Switch to dark theme"); if(themeIconSun){ if(dark) themeIconSun.setAttribute("hidden",""); else themeIconSun.removeAttribute("hidden"); } if(themeIconMoon){ if(dark) themeIconMoon.removeAttribute("hidden"); else themeIconMoon.setAttribute("hidden",""); } }
  if(themeToggle){ themeToggle.addEventListener("click", function(){ var next=isDarkBg()?"#ffffff":"#0d1117"; bgPicker.value=next; applyColor(next); saveColor(next); syncThemeToggle(); }); }
  syncThemeToggle();

  // ---------- Family router (§6.10): offer card, sender, and hand-off receiver ----------
  var routeFile = null, routeKey = "", routePrevFocus = null, handoff = null;
  function cancelHandoff(){                    // tear down a pending hand-off (sender below)
    if (!handoff) return;
    window.removeEventListener("message", handoff.onMsg);
    clearTimeout(handoff.timer);
    handoff = null;
  }
  function showRouteCard(file, key){
    cancelHandoff();                           // a new offer aborts any pending hand-off
    if (id("routeCard").hidden) routePrevFocus = doc.activeElement;  // don't capture our own button
    routeFile = file; routeKey = key;
    var t = FAMILY[key];
    // FSI…PDI bidi-isolate the untrusted name so U+202E-style overrides
    // can't visually reorder the sentence.
    id("routeMsg").textContent = "“\u2068" + short(file.name) + "\u2069” looks like " + t.kind + " — it belongs to " + t.label + ".";
    id("routeGo").textContent = "Open " + t.domain + " ↗";
    id("routeSub").textContent = "Your file stays on this device — nothing is uploaded.";
    id("routeGo").disabled = false;
    id("routeBackdrop").hidden = false; id("routeCard").hidden = false;
    id("routeGo").focus();
  }
  function hideRouteCard(){
    cancelHandoff();                           // dismissal aborts a pending hand-off
    id("routeBackdrop").hidden = true; id("routeCard").hidden = true;
    routeFile = null; routeKey = "";
    if (routePrevFocus && routePrevFocus.focus) routePrevFocus.focus();
  }
  function familyRoute(file){
    var n = String(file && file.name || "").toLowerCase();
    var key = FAMILY_NAMES[n];
    if (!key){
      var i = n.lastIndexOf(".");
      var ext = i >= 0 ? n.slice(i + 1) : "";
      key = FAMILY_MAP[ext];
    }
    if (!key || FAMILY[key].domain === DOMAIN) return false;  // unknown type, or our own → caller keeps its toast
    showRouteCard(file, key);
    return true;
  }
  id("routeGo").addEventListener("click", function(){
    if (!routeFile || id("routeGo").disabled) return;               // no double-fire
    cancelHandoff();
    var t = FAMILY[routeKey], origin = "https://" + t.domain, file = routeFile;
    var w = window.open(origin + "/#fvh=" + encodeURIComponent(short(file.name)));
    if (!w){ id("routeSub").textContent = "Couldn’t open the tab — allow pop-ups for this site and try again."; return; }
    id("routeGo").disabled = true;
    var h = {};
    h.onMsg = function(e){
      if (e.source !== w || e.origin !== origin || !e.data) return;
      if (e.data.type === "fv-ready") w.postMessage({ type:"fv-file", file:file }, origin);
      else if (e.data.type === "fv-ack"){ hideRouteCard(); toast("Sent to " + t.label); }  // hideRouteCard tears the handshake down
    };
    h.timer = setTimeout(function(){
      if (handoff !== h) return;
      cancelHandoff();
      id("routeSub").textContent = "Tab opened — drop the file there.";   // Level-1 fallback
    }, 10000);
    handoff = h;
    window.addEventListener("message", h.onMsg);
  });
  id("routeDismiss").addEventListener("click", hideRouteCard);
  id("routeBackdrop").addEventListener("click", hideRouteCard);

  // Receiver — a sibling family tab hands a File across via postMessage (§6.10).
  window.addEventListener("message", function(e){
    if (FAMILY_ORIGINS.indexOf(e.origin) === -1) return;      // family origins only
    var d = e.data;
    if (d && d.type === "fv-file" && d.file instanceof File){ // clone re-creates a real File in this realm
      readFile(d.file);
      e.source.postMessage({ type:"fv-ack" }, e.origin);      // ack = received and handed to the loader
    }
  });
  function fromLink(key){                                      // ⚠️ stranger-controlled — textContent only
    var m = new RegExp("[#&]" + key + "=([^&]*)").exec(location.hash);
    try { return m && short(decodeURIComponent(m[1])); } catch (_) { return ""; }  // a malformed %-escape must not abort the receiver
  }
  var fvhName = fromLink("fvh");
  if (fvhName != null){
    history.replaceState(null, "", location.pathname + location.search);  // always clear, opener or not
    if (window.opener){
      try { window.opener.postMessage({ type:"fv-ready" }, "*"); } catch(_){ /* opener may be cross-origin */ }
      window.opener = null;    // sever the reverse-navigation channel once the ping is out
      var fvhSub = doc.querySelector(".empty-sub");           // "Receiving …" while the hand-off is pending
      if (fvhSub && fvhName){
        var fvhSubPrev = fvhSub.textContent;
        fvhSub.textContent = "Receiving a file…";                // not its name, which is a stranger's words
        setTimeout(function(){ fvhSub.textContent = fvhSubPrev; }, 10000);
      }
    }
  }

  // A bookmarked or shared link can carry the name of the file last viewed
  // (#name=, set by syncLinkName above). The empty page says only that there
  // was a file: the name is whatever a stranger typed, so it is never shown.
  // Skipped when an #fvh hand-off is already customizing the same element.
  if (fvhName == null && !currentName){
    if (fromLink("name")){
      var lastSub = doc.querySelector(".empty-sub");
      if (lastSub){
        lastSub.textContent = "This link was shared for a file. The file isn’t in the link, so open your own copy.";
      }
    }
  }

  // ---------- Drag & drop / paste ----------
  var dragDepth = 0;
  function showOverlay(s){ overlay.classList.toggle("show", s); }
  window.addEventListener("dragenter", function(e){
    if (e.dataTransfer && Array.prototype.indexOf.call(e.dataTransfer.types || [], "Files") === -1) return;
    e.preventDefault(); dragDepth++; showOverlay(true);
  });
  window.addEventListener("dragover", function(e){ e.preventDefault(); if (e.dataTransfer) e.dataTransfer.dropEffect = "copy"; });
  window.addEventListener("dragleave", function(e){ e.preventDefault(); dragDepth--; if (dragDepth <= 0){ dragDepth = 0; showOverlay(false); } });
  window.addEventListener("drop", function(e){
    e.preventDefault(); dragDepth = 0; showOverlay(false);
    var dt = e.dataTransfer; if (!dt) return;
    if (dt.files && dt.files.length) readFile(dt.files[0]);
  });
  window.addEventListener("paste", function(e){
    var cd = e.clipboardData || window.clipboardData; if (!cd) return;
    if (cd.files && cd.files.length){ e.preventDefault(); readFile(cd.files[0]); }
  });

  // Footer year. Set here because the CSP blocks inline scripts.
  doc.getElementById("footer-year").textContent = new Date().getFullYear();
})();
