# Decoy browser extension (links and downloads only)

It does two things and nothing else:
1. **Links**: right-click a link → "Check link with Decoy", paste a link in the popup, or turn on **Gate mode** (links to other websites are checked first; hold Alt to skip once).
2. **Downloaded files**: pictures, audio, video, PDFs, Office files, zips, apps. Checked when the download finishes, or right-click an image/audio/video, or drop a file in the popup.

It never reads page content, passwords or history. It talks only to the Decoy app on your computer.

## Also catches
- **ClickFix / fake "verify you are human" boxes** that secretly copy a command to your clipboard.
- **QR codes in pictures** (screenshots, photos, downloads): the hidden link is read and checked in the safe room. PDFs are not scanned for QR codes yet.

## Install (developer mode)
1. Start the app: `cd app && npm start`
2. Chrome/Edge/Brave: open `chrome://extensions` → Developer mode → **Load unpacked** → pick this `extension` folder.
   Firefox: `about:debugging` → This Firefox → **Load Temporary Add-on** → pick `manifest.json`.
3. Settings page opens. Copy the pairing code from http://127.0.0.1:4177/#/extension, paste it, tick consent, Save.

## Limits (honest)
- Not a virus scanner: no signature database. ALLOW means "these checks found nothing".
- Downloads are re-fetched by the app. Files behind a login need "Allow all sites" in settings (the extension then fetches with your cookies), or drop the file in the popup.
- Chrome on Android has no extensions. Firefox for Android works but has no right-click menu.
