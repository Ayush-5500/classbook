# Classbook: questions and common problems

## Basic questions

**Is it free?** Yes. It has no ads, no account and no in-app purchases.

**Is my data uploaded anywhere?** No. Everything stays on your phone. A backup only goes where you send it.

**Which phones does it work on?** Android 8.0 or newer. On an iPhone or a laptop, use the browser version from the README.

**How do I remove the sample data?** Tap **Start fresh** on the pink banner at the top.

**How is "classes I can skip" worked out?** It is the number of classes you can miss while staying at or above your target. The target is 75% unless you change it. Change it in **Settings**.

**My university uses a different grade scale.** Change it in **Settings > Grade scale**. You can edit both the percentage ranges and the points.

**What is the difference between SGPA and CGPA?** SGPA covers this semester. CGPA covers this semester plus the past ones you add under **Marks > Past semesters**.

## Common problems

**"App not installed" while installing the APK**
- You may already have Classbook from another source, signed with a different key. Back up your data, uninstall the old app, then install this one.
- Make sure the download finished. A partly downloaded APK won't install.

**"For your security, your phone is not allowed to install unknown apps"**
Tap **Settings** on that message, turn on **Allow from this source** for your browser or file manager, and go back.

**Play Protect warns about the app**
That happens for apps that aren't from the Play Store. Tap **More details > Install anyway**. The full source code is in this repository, so you can check exactly what it does.

**Calendar sync shows nothing**
- Allow calendar access when Classbook asks. If you said no, turn it on in **Settings > Apps > Classbook > Permissions**.
- Your calendar events need the same names as your subjects for Classbook to match them.

**My data disappeared after clearing the browser (browser version)**
The browser version keeps data in that browser only. Clearing site data deletes it. Make regular backups from **Settings**.

**I'm moving to a new phone**
On the old phone, use **Settings > Back up to Google Drive**. Install Classbook on the new phone and restore that file from **Settings**.

**Building: "No module named PIL" or "No module named cryptography"**
Run `pip install pillow cryptography`, then build again.

**Building: the new APK won't install over the old one**
It was signed with a different key. Use the same `signing-key/` folder for every build, and raise `VERSION_CODE` each time.

## Still stuck?

Open an issue with your phone model, Android version and the steps that cause the problem.
