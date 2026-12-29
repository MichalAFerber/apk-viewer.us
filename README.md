# APK Viewer

Drag & drop an Android app (`.apk`) and see **what it can ask for, who signed it, and
whether it changed since**. It's a **viewer**: it reads the file and never runs it. No
accounts and no uploads. Everything runs locally in your browser.

**Live:** <https://apk-viewer.us/>

![License](https://img.shields.io/badge/license-MIT-blue)

> **Class A (open source).** Part of the **[File Viewer](https://file-viewer.us/) family**:
> APK, Audio, Cert, Data, DMG, DOCX, EML, ePUB, EXE, HTML, Image, Log, Markdown, PDF, PPTX,
> PUB, Sheets, and Video each have their own viewer.

## Features

- **Permissions in plain words**: the sensitive ones explained, the rest listed by name.
- **Bigger powers**: accessibility, device admin, reading notifications, VPN, and keyboards. These
  aren't permissions, and you turn each one on yourself.
- **Signature check**: schemes v1, v2, v3, and v3.1, and a note when there is a v3.2. A gray badge means the file is
  unchanged since it was signed. A red one means it was changed after signing.
- **Signer**: the name given and the full SHA-256 fingerprint, to compare with the one the
  maker publishes.
- **The app itself**: name, icon, version, package, the Android version it needs, and size.
- **Split apps**: a piece of an app says that it's a piece, and what it can ask for itself.
- **Built-in example**, made up for the page. There's no sample file to download.
- **No build and no dependencies.** It works offline, even from `file://`.
- **Private page counts**: self-hosted, cookieless [Plausible](https://plausible.io/). It never
  gets a file or a file name.

## Supported file types

`.apk`

## Quick start

Download this repository (**Code → Download ZIP**), unzip it, and double-click `index.html`.
Keep the other files beside it. Or serve the folder:

```sh
python3 -m http.server 8080   # then open http://localhost:8080
```

## How it works

An APK is a ZIP file. [`apk-core.js`](apk-core.js) reads its list of contents, the packed
`AndroidManifest.xml`, and the resource table, then checks the signature.
[`sign-core.js`](sign-core.js) holds the certificate and signature code, and is the same file
in [dmg-viewer.us](https://github.com/MichalAFerber/dmg-viewer.us) and
[exe-viewer.us](https://github.com/MichalAFerber/exe-viewer.us).
SHA-1 and SHA-256 are computed a piece at a time, so a large file is never held in memory. The
page puts text from a file on the screen only as text, and the content security policy in
[`_headers`](_headers) allows connections only to the page counter.

Every size, count, and depth in a file is checked against a limit before it's used. A file that
goes past one gets a sentence that says it can't be shown.

A file can be built so that Android reads it one way and a page like this another, to hide
something. So the page accepts a manifest and a resource table only in the form that real build
tools write, measured on 442 real apps, and says it can't read any other. If a permission is named
somewhere the page doesn't expect, it says that its list may not be complete.

An app can keep a text in its resource table, with a different copy for each kind of phone. What
guards a part of the app counts if any copy says it. The name and the version are the ones a phone
set to U.S. English shows. If they differ between phones for any other reason, such as the Android
version, the page says it couldn't tell. One of the 442 apps does that.
[`test/disagree.test.mjs`](test/disagree.test.mjs) holds the tricks we know of.

The address keeps the name of the file you opened, after a `#`, where browsers don't send it to
any server. Someone who opens such a link is told that it was shared for a file, and not the name.

## What it can't tell you

These pages read honest files right and refuse odd ones, but someone who works at it may still find
a way to fool them.

- A signature says who signed a file and that it's unchanged. It doesn't say what the app does.
- Anyone can put any name in an Android certificate. Compare the fingerprint.
- A key that was replaced (rotated) is shown with the old one, and which phones go by each. The
  page checks both signatures but not the record that links the two keys.
- A v1 signature beside a newer one isn't checked, and the page says so. Only phones older than
  Android 7 use it.
- Android adds a few permissions by itself to apps made for old versions, such as call history
  for an app from before Android 4.1 that asks for contacts. The page lists what the app asks for.
- Android's tools add a list of an app's building blocks beside its signature, for Google to read.
  The signature doesn't cover it, and the page mentions it only if it's unusually big.
- Android 17 adds signature scheme v3.2, with a second key that browsers can't check yet. If a file
  has one, or says it had one, the badge says "Signature not checked."
- In other languages the app may show another name. The icon is picked as a phone with Android 13
  would, and other phones may show another.
- Google's source stamp, v4 signatures (a separate file), `.apks`, `.xapk`, and `.aab` files
  aren't read.

## Tests

```sh
npm ci
npm run lint
npm test    # reader and signature tests, then headless Chromium under the real headers
```

The test files are built from nothing by [`test/build-apk.mjs`](test/build-apk.mjs), signed
with keys made on the spot. No one else's program is in this repository.

## Deploy

A push to `main` deploys to the Cloudflare Pages project `apk-viewer-us` through
[`deploy.yml`](.github/workflows/deploy.yml). Pull requests get a preview.

## Credits

| What | By | License |
| --- | --- | --- |
| [JetBrains Mono](https://github.com/JetBrains/JetBrainsMono) (headings) | The JetBrains Mono Project Authors | SIL OFL 1.1 |
| Some menu icons, from [vscode-icons](https://github.com/vscode-icons/vscode-icons) | Roberto Huertas and contributors | CC BY-SA 4.0 |
| [Plausible](https://plausible.io/) tracker script (tests only) | Plausible Insights OÜ | MIT |

The rest of the menu icons are in [NOTICE.md](NOTICE.md).

## Standards

Built to the TGWAB Dev Standards **v7.2.0** (internal).

## Deviations

- Buttons in the header are 40 px, not 44 px, to match the other viewers.
- `security.txt` gives the address the other viewers give, not `security@techguywithabeard.com`.

## License

[MIT](LICENSE) © 2026 Michal Ferber, aka **TechGuyWithABeard**.
