# Classbook

*Made by **[Ayush](https://github.com/Ayush-5500)** · [@Ayush-5500](https://github.com/Ayush-5500)*

**Your college register, grade card and diary in one offline phone app.** Track attendance per subject, see how many classes you can still skip, work out your SGPA and CGPA, and never miss a deadline or exam.

![Platform: Android](https://img.shields.io/badge/platform-Android%208%2B-3ddc84)
![Works offline](https://img.shields.io/badge/works-offline-5b4be8)
![No ads, no tracking](https://img.shields.io/badge/ads-none-ff6b8b)
![License: MIT](https://img.shields.io/badge/license-MIT-blue)

| Attendance | Marks & GPA | Deadlines |
|---|---|---|
| ![Attendance screen with an 84% ring and per-subject bars](docs/screenshots/attendance.png) | ![Marks screen showing SGPA 8.05 and grades per subject](docs/screenshots/marks.png) | ![Deadlines screen with assignments, a quiz and an exam](docs/screenshots/deadlines.png) |

*The screenshots show the built-in sample data.*

## Try it

- **Android:** download `Classbook.apk` from [Releases](../../releases/latest) and install it. Steps are below.
- **In your browser:** open the [live demo](https://Ayush-5500.github.io/classbook/app/). It works on a phone or a laptop and keeps your data in that browser.

## Features

**Attendance**
- One tap after each class: **Present** or **Absent**.
- An overall ring, plus a bar for each subject with your target line, 75% by default.
- It tells you how many more classes you can skip and still stay above target, or how many you need to attend to get back.

**Marks and GPA**
- Enter marks per subject and get the grade and grade points straight away.
- **SGPA** for this semester and **CGPA** across past semesters.
- The grade scale can be changed to match your university.

**Timetable**
- A day-by-day view and a weekly timetable.
- Change or cancel a class for one day only.
- *Android:* read your timetable from your phone's calendar, or export it as a calendar file so your classes show up in your calendar widget.

**Deadlines and exams**
- Assignments, lab records, quizzes and exams, grouped into Today and tomorrow, This week and Later.
- A countdown on every item.

**Your data stays yours**
- No account, no internet, no ads. Everything is stored on your phone.
- Back up to Google Drive or a file, and restore at any time.
- Starts with sample subjects so you can explore. Tap **Start fresh** when you are ready.

## Install on Android, step by step

1. On your phone, open [Releases](../../releases/latest) and tap **Classbook.apk** to download it.
2. Open the downloaded file. If Android asks, allow installing apps from your browser or file manager. This is needed once.
3. Tap **Install**, then **Open**.
4. Look around with the sample data, then tap **Start fresh** and add your own subjects in **Settings**.

Needs Android 8.0 or newer. The only permission it asks for is calendar access, and only if you use calendar sync.

## Use it on any device

`app/index.html` is the whole app in one file. It needs no server and no internet.

- **From GitHub Pages:** see the live demo link above. On a phone, use your browser's **Add to Home screen** to keep it like an app.
- **From your computer:** download this repository and double-click `app/index.html`.

## Build the APK yourself

The builder is plain Python. You don't need Android Studio, Gradle or the Android SDK.

1. Install Python 3.10 or newer.
2. Install the two libraries it uses:
   ```bash
   pip install pillow cryptography
   ```
3. Build:
   ```bash
   python builder/build.py
   ```
   The app appears at `out/Classbook.apk`.
4. Check it:
   ```bash
   python builder/verify.py out/Classbook.apk
   ```
   It should end with `ALL CHECKS PASSED`.

The first build creates a signing key in `signing-key/`. **Keep that folder private and back it up.** Android only installs an update over an existing app if it is signed with the same key. `.gitignore` already keeps the folder out of git.

To release a new version, raise `VERSION_CODE` and `VERSION_NAME` near the top of `builder/build.py`.

## How it works

```
app/index.html       The whole app: screens, logic and storage (HTML, CSS, JavaScript)
builder/build.py     Turns index.html into a signed APK: a small WebView app, icons, manifest
builder/dexgen.py    Writes the Android bytecode (classes.dex) directly from Python
builder/verify.py    Checks the APK's structure and signature
docs/screenshots/    Pictures used in this README
```

The Android app is a thin WebView around `app/index.html`. Data is kept in the browser's storage and backed up through a small Android bridge.

## FAQ

**Is my data uploaded anywhere?** No. The app has no internet permission. Backups go only where you send them.

**My college uses a different grade scale.** Change it in **Settings > Grade scale**.

**Can I use it on iPhone?** Yes, through the browser version. Open it in Safari and choose **Add to Home Screen**.

## Contributing

Issues and pull requests are welcome. If you find a bug, open an issue with your phone model and the steps to reproduce it.

## Questions or problems?

See the [FAQ and troubleshooting guide](FAQ.md).

## License

[MIT](LICENSE) © 2026 [Ayush](https://github.com/Ayush-5500) ([@Ayush-5500](https://github.com/Ayush-5500)).

You are free to use, change and share this app. The licence asks you to keep the copyright line above, so please credit Ayush when you use it. Built with the help of [Claude](https://claude.ai).
