"""Builds Classbook.apk from scratch: DEX, binary manifest, resource table, icons, zip, APK Signature Scheme v2."""
import struct, zipfile, io, os, hashlib, datetime, sys
sys.path.insert(0, os.path.dirname(__file__))
from dexgen import Dex, Method

HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, 'out')
os.makedirs(OUT, exist_ok=True)
PKG = 'app.classbook.student'
VERSION_CODE, VERSION_NAME = 6, '6.0'

# ============================================================ DEX (Java equivalent in comments)
C = 'Lapp/classbook/student/MainActivity;'
ACT, CW = 'Landroid/app/Activity;', 'Landroid/content/ContextWrapper;'
STR, OBJ, V, Z, I_ = 'Ljava/lang/String;', 'Ljava/lang/Object;', 'V', 'Z', 'I'
WV, WS, WVC, VCB = 'Landroid/webkit/WebView;', 'Landroid/webkit/WebSettings;', 'Landroid/webkit/WebViewClient;', 'Landroid/webkit/ValueCallback;'
INTENT, URI, CR, BUNDLE, WIN, VIEW, CTX = 'Landroid/content/Intent;', 'Landroid/net/Uri;', 'Landroid/content/ContentResolver;', 'Landroid/os/Bundle;', 'Landroid/view/Window;', 'Landroid/view/View;', 'Landroid/content/Context;'
FILE, FIS, FOS, FD, IS, OS, BAOS = 'Ljava/io/File;', 'Ljava/io/FileInputStream;', 'Ljava/io/FileOutputStream;', 'Ljava/io/FileDescriptor;', 'Ljava/io/InputStream;', 'Ljava/io/OutputStream;', 'Ljava/io/ByteArrayOutputStream;'
RUNNABLE, JSI, BYTES = 'Ljava/lang/Runnable;', 'Landroid/webkit/JavascriptInterface;', '[B'
CURSOR, SB, SARR, IARR, CANCEL = 'Landroid/database/Cursor;', 'Ljava/lang/StringBuilder;', '[Ljava/lang/String;', '[I', 'Landroid/os/CancellationSignal;'
READ_CAL = 'android.permission.READ_CALENDAR'

f_wv, f_pending, f_mime, f_opened, f_req, f_code = (C, 'wv', WV), (C, 'pending', STR), (C, 'pendingMime', STR), (C, 'opened', STR), (C, 'req', INTENT), (C, 'reqCode', I_)
m = lambda cls, name, ret, *params: (cls, name, ret, list(params))
EVAL = m(WV, 'evaluateJavascript', V, STR, VCB)
READALL = m(C, 'readAll', STR, IS)

methods = [
    # public MainActivity() { super(); }
    Method(C, '<init>', V, [], 0x10001, 0, [
        ('invoke-direct', ['p0'], m(ACT, '<init>', V)),
        ('return-void',)]),

    # protected void onCreate(Bundle b)
    Method(C, 'onCreate', V, [BUNDLE], 0x4, 3, [
        ('invoke-super', ['p0', 'p1'], m(ACT, 'onCreate', V, BUNDLE)),
        ('const4', 'v0', 1),
        ('invoke-virtual', ['p0', 'v0'], m(ACT, 'requestWindowFeature', Z, I_)),      # no title bar
        ('invoke-virtual', ['p0'], m(ACT, 'getWindow', WIN)),
        ('move-result-object', 'v0'),
        ('const', 'v1', 0xff0d0b1a),
        ('invoke-virtual', ['v0', 'v1'], m(WIN, 'setStatusBarColor', V, I_)),
        ('new-instance', 'v0', WV),
        ('invoke-direct', ['v0', 'p0'], m(WV, '<init>', V, CTX)),
        ('iput-object', 'v0', 'p0', f_wv),
        ('const', 'v1', 0xff0d0b1a),
        ('invoke-virtual', ['v0', 'v1'], m(WV, 'setBackgroundColor', V, I_)),
        ('invoke-virtual', ['v0'], m(WV, 'getSettings', WS)),
        ('move-result-object', 'v1'),
        ('const4', 'v2', 1),
        ('invoke-virtual', ['v1', 'v2'], m(WS, 'setJavaScriptEnabled', V, Z)),
        ('invoke-virtual', ['v1', 'v2'], m(WS, 'setDomStorageEnabled', V, Z)),
        ('invoke-virtual', ['v1', 'v2'], m(WS, 'setAllowFileAccess', V, Z)),
        ('const-string', 'v1', 'Android'),
        ('invoke-virtual', ['v0', 'p0', 'v1'], m(WV, 'addJavascriptInterface', V, OBJ, STR)),
        ('new-instance', 'v1', WVC),
        ('invoke-direct', ['v1'], m(WVC, '<init>', V)),
        ('invoke-virtual', ['v0', 'v1'], m(WV, 'setWebViewClient', V, WVC)),
        ('const-string', 'v1', 'file:///android_asset/index.html'),
        ('invoke-virtual', ['v0', 'v1'], m(WV, 'loadUrl', V, STR)),
        ('invoke-virtual', ['p0', 'v0'], m(ACT, 'setContentView', V, VIEW)),
        ('return-void',)]),

    # public void onBackPressed() { if (wv.canGoBack()) wv.goBack(); else super.onBackPressed(); }
    Method(C, 'onBackPressed', V, [], 0x1, 2, [
        ('iget-object', 'v0', 'p0', f_wv),
        ('invoke-virtual', ['v0'], m(WV, 'canGoBack', Z)),
        ('move-result', 'v1'),
        ('if-eqz', 'v1', 'sup'),
        ('invoke-virtual', ['v0'], m(WV, 'goBack', V)),
        ('return-void',),
        ('label', 'sup'),
        ('invoke-super', ['p0'], m(ACT, 'onBackPressed', V)),
        ('return-void',)]),

    # @JavascriptInterface public void saveState(String s) — write state.tmp, fsync, rename to state.json
    Method(C, 'saveState', V, [STR], 0x1, 4, [
        ('label', 'ts'),
        ('invoke-virtual', ['p0'], m(CW, 'getFilesDir', FILE)),
        ('move-result-object', 'v0'),
        ('new-instance', 'v1', FILE),
        ('const-string', 'v2', 'state.tmp'),
        ('invoke-direct', ['v1', 'v0', 'v2'], m(FILE, '<init>', V, FILE, STR)),
        ('new-instance', 'v2', FOS),
        ('invoke-direct', ['v2', 'v1'], m(FOS, '<init>', V, FILE)),
        ('invoke-virtual', ['p1'], m(STR, 'getBytes', BYTES)),
        ('move-result-object', 'v3'),
        ('invoke-virtual', ['v2', 'v3'], m(FOS, 'write', V, BYTES)),
        ('invoke-virtual', ['v2'], m(FOS, 'getFD', FD)),
        ('move-result-object', 'v3'),
        ('invoke-virtual', ['v3'], m(FD, 'sync', V)),
        ('invoke-virtual', ['v2'], m(FOS, 'close', V)),
        ('new-instance', 'v2', FILE),
        ('const-string', 'v3', 'state.json'),
        ('invoke-direct', ['v2', 'v0', 'v3'], m(FILE, '<init>', V, FILE, STR)),
        ('invoke-virtual', ['v1', 'v2'], m(FILE, 'renameTo', Z, FILE)),
        ('label', 'te'),
        ('return-void',),
        ('label', 'catch'),
        ('return-void',)], tries=[('ts', 'te', 'catch')], annotated=True),

    # @JavascriptInterface public String loadState() — read state.json or return null
    Method(C, 'loadState', STR, [], 0x1, 3, [
        ('label', 'ts'),
        ('invoke-virtual', ['p0'], m(CW, 'getFilesDir', FILE)),
        ('move-result-object', 'v0'),
        ('new-instance', 'v1', FILE),
        ('const-string', 'v2', 'state.json'),
        ('invoke-direct', ['v1', 'v0', 'v2'], m(FILE, '<init>', V, FILE, STR)),
        ('new-instance', 'v0', FIS),
        ('invoke-direct', ['v0', 'v1'], m(FIS, '<init>', V, FILE)),
        ('invoke-static', ['v0'], READALL),
        ('move-result-object', 'v0'),
        ('label', 'te'),
        ('return-object', 'v0'),
        ('label', 'catch'),
        ('const4', 'v0', 0),
        ('return-object', 'v0')], tries=[('ts', 'te', 'catch')], annotated=True),

    # static String readAll(InputStream in)
    Method(C, 'readAll', STR, [IS], 0x9, 4, [
        ('new-instance', 'v0', BAOS),
        ('invoke-direct', ['v0'], m(BAOS, '<init>', V)),
        ('const16', 'v1', 8192),
        ('new-array', 'v1', 'v1', BYTES),
        ('label', 'loop'),
        ('invoke-virtual', ['p0', 'v1'], m(IS, 'read', I_, BYTES)),
        ('move-result', 'v2'),
        ('if-lez', 'v2', 'done'),
        ('const4', 'v3', 0),
        ('invoke-virtual', ['v0', 'v1', 'v3', 'v2'], m(BAOS, 'write', V, BYTES, I_, I_)),
        ('goto', 'loop'),
        ('label', 'done'),
        ('invoke-virtual', ['p0'], m(IS, 'close', V)),
        ('invoke-virtual', ['v0'], m(BAOS, 'toString', STR)),
        ('move-result-object', 'v0'),
        ('return-object', 'v0')], static=True),

    # @JavascriptInterface public void saveFile(String name, String mime, String text) — system "Save to…" picker
    Method(C, 'saveFile', V, [STR, STR, STR], 0x1, 2, [
        ('iput-object', 'p3', 'p0', f_pending),
        ('iput-object', 'p2', 'p0', f_mime),
        ('new-instance', 'v0', INTENT),
        ('const-string', 'v1', 'android.intent.action.CREATE_DOCUMENT'),
        ('invoke-direct', ['v0', 'v1'], m(INTENT, '<init>', V, STR)),
        ('const-string', 'v1', 'android.intent.category.OPENABLE'),
        ('invoke-virtual', ['v0', 'v1'], m(INTENT, 'addCategory', INTENT, STR)),
        ('invoke-virtual', ['v0', 'p2'], m(INTENT, 'setType', INTENT, STR)),
        ('const-string', 'v1', 'android.intent.extra.TITLE'),
        ('invoke-virtual', ['v0', 'v1', 'p1'], m(INTENT, 'putExtra', INTENT, STR, STR)),
        ('iput-object', 'v0', 'p0', f_req),
        ('const4', 'v1', 1),
        ('iput', 'v1', 'p0', f_code),
        ('invoke-virtual', ['p0', 'p0'], m(ACT, 'runOnUiThread', V, RUNNABLE)),
        ('return-void',)], annotated=True),

    # @JavascriptInterface public void openFile() — system "Open" picker
    Method(C, 'openFile', V, [], 0x1, 2, [
        ('new-instance', 'v0', INTENT),
        ('const-string', 'v1', 'android.intent.action.OPEN_DOCUMENT'),
        ('invoke-direct', ['v0', 'v1'], m(INTENT, '<init>', V, STR)),
        ('const-string', 'v1', 'android.intent.category.OPENABLE'),
        ('invoke-virtual', ['v0', 'v1'], m(INTENT, 'addCategory', INTENT, STR)),
        ('const-string', 'v1', '*/*'),
        ('invoke-virtual', ['v0', 'v1'], m(INTENT, 'setType', INTENT, STR)),
        ('iput-object', 'v0', 'p0', f_req),
        ('const4', 'v1', 2),
        ('iput', 'v1', 'p0', f_code),
        ('invoke-virtual', ['p0', 'p0'], m(ACT, 'runOnUiThread', V, RUNNABLE)),
        ('return-void',)], annotated=True),

    # @JavascriptInterface public String takeOpened()
    Method(C, 'takeOpened', STR, [], 0x1, 2, [
        ('iget-object', 'v0', 'p0', f_opened),
        ('const4', 'v1', 0),
        ('iput-object', 'v1', 'p0', f_opened),
        ('return-object', 'v0')], annotated=True),

    # public void run() — runs on the UI thread
    Method(C, 'run', V, [], 0x1, 3, [
        ('label', 'ts'),
        ('iget', 'v1', 'p0', f_code),
        ('const4', 'v0', 3),
        ('if-ne', 'v1', 'v0', 'start'),
        # requestPermissions(new String[]{READ_CALENDAR}, 3)
        ('const4', 'v0', 1),
        ('new-array', 'v0', 'v0', SARR),
        ('const4', 'v1', 0),
        ('const-string', 'v2', READ_CAL),
        ('aput-object', 'v2', 'v0', 'v1'),
        ('const4', 'v1', 3),
        ('invoke-virtual', ['p0', 'v0', 'v1'], m(ACT, 'requestPermissions', V, SARR, I_)),
        ('return-void',),
        ('label', 'start'),
        ('iget-object', 'v0', 'p0', f_req),
        ('iget', 'v1', 'p0', f_code),
        ('invoke-virtual', ['p0', 'v0', 'v1'], m(ACT, 'startActivityForResult', V, INTENT, I_)),
        ('label', 'te'),
        ('return-void',),
        ('label', 'catch'),
        ('iget-object', 'v0', 'p0', f_wv),
        ('const-string', 'v1', 'window.__nativeFail&&window.__nativeFail()'),
        ('const4', 'v2', 0),
        ('invoke-virtual', ['v0', 'v1', 'v2'], EVAL),
        ('return-void',)], tries=[('ts', 'te', 'catch')]),

    # protected void onActivityResult(int rq, int rc, Intent data)
    Method(C, 'onActivityResult', V, [I_, I_, INTENT], 0x4, 4, [
        ('invoke-super', ['p0', 'p1', 'p2', 'p3'], m(ACT, 'onActivityResult', V, I_, I_, INTENT)),
        ('const4', 'v0', -1),
        ('if-ne', 'p2', 'v0', 'ret'),              # not RESULT_OK
        ('if-eqz', 'p3', 'ret'),
        ('label', 'tA'),
        ('invoke-virtual', ['p3'], m(INTENT, 'getData', URI)),
        ('move-result-object', 'v0'),
        ('if-eqz', 'v0', 'ret2'),
        ('invoke-virtual', ['p0'], m(CW, 'getContentResolver', CR)),
        ('move-result-object', 'v1'),
        ('const4', 'v2', 1),
        ('if-ne', 'p1', 'v2', 'open'),
        # --- save: write pending text to the chosen file
        ('invoke-virtual', ['v1', 'v0'], m(CR, 'openOutputStream', OS, URI)),
        ('move-result-object', 'v2'),
        ('iget-object', 'v3', 'p0', f_pending),
        ('invoke-virtual', ['v3'], m(STR, 'getBytes', BYTES)),
        ('move-result-object', 'v3'),
        ('invoke-virtual', ['v2', 'v3'], m(OS, 'write', V, BYTES)),
        ('invoke-virtual', ['v2'], m(OS, 'close', V)),
        ('const4', 'v3', 0),
        ('iput-object', 'v3', 'p0', f_pending),
        ('iget-object', 'v2', 'p0', f_wv),
        ('const-string', 'v3', 'window.__nativeSaved&&window.__nativeSaved()'),
        ('const4', 'v1', 0),
        ('invoke-virtual', ['v2', 'v3', 'v1'], EVAL),
        ('const-string', 'v1', 'text/calendar'),
        ('iget-object', 'v2', 'p0', f_mime),
        ('invoke-virtual', ['v1', 'v2'], m(STR, 'equals', Z, OBJ)),
        ('move-result', 'v1'),
        ('label', 'tAend'),
        ('if-eqz', 'v1', 'ret2'),
        # --- calendar file: offer to open it in the calendar app (failure here is silent)
        ('label', 'tB'),
        ('new-instance', 'v1', INTENT),
        ('const-string', 'v2', 'android.intent.action.VIEW'),
        ('invoke-direct', ['v1', 'v2'], m(INTENT, '<init>', V, STR)),
        ('const-string', 'v2', 'text/calendar'),
        ('invoke-virtual', ['v1', 'v0', 'v2'], m(INTENT, 'setDataAndType', INTENT, URI, STR)),
        ('const4', 'v2', 1),
        ('invoke-virtual', ['v1', 'v2'], m(INTENT, 'addFlags', INTENT, I_)),
        ('invoke-virtual', ['p0', 'v1'], m(ACT, 'startActivity', V, INTENT)),
        ('label', 'tBend'),
        ('goto', 'ret2'),
        # --- open: read the chosen file and hand it to the page
        ('label', 'open'),
        ('const4', 'v2', 2),
        ('if-ne', 'p1', 'v2', 'ret2'),
        ('label', 'tC'),
        ('invoke-virtual', ['v1', 'v0'], m(CR, 'openInputStream', IS, URI)),
        ('move-result-object', 'v2'),
        ('invoke-static', ['v2'], READALL),
        ('move-result-object', 'v2'),
        ('iput-object', 'v2', 'p0', f_opened),
        ('iget-object', 'v2', 'p0', f_wv),
        ('const-string', 'v3', 'window.__nativeOpened&&window.__nativeOpened()'),
        ('const4', 'v1', 0),
        ('invoke-virtual', ['v2', 'v3', 'v1'], EVAL),
        ('label', 'tCend'),
        ('label', 'ret2'),
        ('return-void',),
        ('label', 'catch'),
        ('iget-object', 'v0', 'p0', f_wv),
        ('const-string', 'v1', 'window.__nativeFail&&window.__nativeFail()'),
        ('const4', 'v2', 0),
        ('invoke-virtual', ['v0', 'v1', 'v2'], EVAL),
        ('label', 'ret'),
        ('return-void',)], tries=[('tA', 'tAend', 'catch'), ('tB', 'tBend', 'ret2'), ('tC', 'tCend', 'catch')]),    # @JavascriptInterface public int checkPerm() { return checkSelfPermission(READ_CALENDAR); }  (0 = allowed)
    Method(C, 'checkPerm', I_, [], 0x1, 1, [
        ('const-string', 'v0', READ_CAL),
        ('invoke-virtual', ['p0', 'v0'], m(CW, 'checkSelfPermission', I_, STR)),
        ('move-result', 'v0'),
        ('return', 'v0')], annotated=True),

    # @JavascriptInterface public void askPerm() { reqCode = 3; runOnUiThread(this); }
    Method(C, 'askPerm', V, [], 0x1, 1, [
        ('const4', 'v0', 3),
        ('iput', 'v0', 'p0', f_code),
        ('invoke-virtual', ['p0', 'p0'], m(ACT, 'runOnUiThread', V, RUNNABLE)),
        ('return-void',)], annotated=True),

    # @JavascriptInterface public String queryCalendar(String uri) — read-only query of calendar instances.
    # Returns rows joined by \x1e, fields by \x1f: begin, end, title, eventLocation, allDay, calendar_displayName, event_id, calendar_id
    Method(C, 'queryCalendar', STR, [STR], 0x1, 6, [
        ('label', 'ts'),
        ('invoke-virtual', ['p0'], m(CW, 'getContentResolver', CR)),
        ('move-result-object', 'v0'),
        ('invoke-static', ['p1'], m(URI, 'parse', URI, STR)),
        ('move-result-object', 'v1'),
        ('const16', 'v2', 8),
        ('new-array', 'v2', 'v2', SARR),
    ] + sum(([('const16', 'v3', i), ('const-string', 'v4', col), ('aput-object', 'v4', 'v2', 'v3')]
             for i, col in enumerate(['begin', 'end', 'title', 'eventLocation', 'allDay', 'calendar_displayName', 'event_id', 'calendar_id'])), []) + [
        ('const4', 'v3', 0),
        ('invoke-virtual', ['v0', 'v1', 'v2', 'v3', 'v3'], m(CR, 'query', CURSOR, URI, SARR, BUNDLE, CANCEL)),
        ('move-result-object', 'v0'),
        ('if-eqz', 'v0', 'none'),
        ('new-instance', 'v1', SB),
        ('invoke-direct', ['v1'], m(SB, '<init>', V)),
        ('label', 'row'),
        ('invoke-interface', ['v0'], m(CURSOR, 'moveToNext', Z)),
        ('move-result', 'v2'),
        ('if-eqz', 'v2', 'done'),
        ('const4', 'v3', 0),
        ('label', 'col'),
        ('invoke-interface', ['v0', 'v3'], m(CURSOR, 'getString', STR, I_)),
        ('move-result-object', 'v4'),
        ('invoke-virtual', ['v1', 'v4'], m(SB, 'append', SB, STR)),
        ('const-string', 'v4', '\x1f'),
        ('invoke-virtual', ['v1', 'v4'], m(SB, 'append', SB, STR)),
        ('add-int/lit8', 'v3', 'v3', 1),
        ('const16', 'v5', 8),
        ('if-lt', 'v3', 'v5', 'col'),
        ('const-string', 'v4', '\x1e'),
        ('invoke-virtual', ['v1', 'v4'], m(SB, 'append', SB, STR)),
        ('goto', 'row'),
        ('label', 'done'),
        ('invoke-interface', ['v0'], m(CURSOR, 'close', V)),
        ('invoke-virtual', ['v1'], m(SB, 'toString', STR)),
        ('move-result-object', 'v0'),
        ('label', 'te'),
        ('return-object', 'v0'),
        ('label', 'none'),
        ('label', 'catch'),
        ('const4', 'v0', 0),
        ('return-object', 'v0')], tries=[('ts', 'te', 'catch')], annotated=True),

    # public void onRequestPermissionsResult(int, String[], int[]) — tell the page
    Method(C, 'onRequestPermissionsResult', V, [I_, SARR, IARR], 0x1, 3, [
        ('iget-object', 'v0', 'p0', f_wv),
        ('const-string', 'v1', 'window.__permResult&&window.__permResult()'),
        ('const4', 'v2', 0),
        ('invoke-virtual', ['v0', 'v1', 'v2'], EVAL),
        ('return-void',)]),

    # protected void onResume() { super.onResume(); page re-syncs the calendar }
    Method(C, 'onResume', V, [], 0x4, 3, [
        ('invoke-super', ['p0'], m(ACT, 'onResume', V)),
        ('iget-object', 'v0', 'p0', f_wv),
        ('if-eqz', 'v0', 'r'),
        ('const-string', 'v1', 'window.__resume&&window.__resume()'),
        ('const4', 'v2', 0),
        ('invoke-virtual', ['v0', 'v1', 'v2'], EVAL),
        ('label', 'r'),
        ('return-void',)]),
]


dex = Dex()
dex.add_class(C, ACT, [RUNNABLE], [f_wv, f_pending, f_mime, f_opened, f_req, f_code], methods, annotation_type=JSI)
DEX = dex.build()

# ============================================================ binary XML (AXML)
ANDROID_NS = 'http://schemas.android.com/apk/res/android'
T_REF, T_STR, T_DEC, T_HEX, T_BOOL = 0x01, 0x03, 0x10, 0x11, 0x12
A = {  # framework attribute resource ids (public, stable)
    'label': 0x01010001, 'icon': 0x01010002, 'name': 0x01010003, 'exported': 0x01010010,
    'screenOrientation': 0x0101001e, 'configChanges': 0x0101001f, 'drawable': 0x01010199,
    'minSdkVersion': 0x0101020c, 'versionCode': 0x0101021b, 'versionName': 0x0101021c,
    'windowSoftInputMode': 0x0101022b, 'targetSdkVersion': 0x01010270, 'allowBackup': 0x01010280,
}

def chunk(typ, hdr_extra, body, hdr_size=None):
    hs = hdr_size or 8 + len(hdr_extra)
    return struct.pack('<HHI', typ, hs, hs + len(body)) + hdr_extra + body

def string_pool(strings):
    offs, data = [], bytearray()
    for s in strings:
        offs.append(len(data))
        u = s.encode('utf-16-le'); n = len(u) // 2; assert n < 0x8000
        data += struct.pack('<H', n) + u + b'\0\0'
    while len(data) % 4: data.append(0)
    hdr = struct.pack('<IIIII', len(strings), 0, 0, 28 + 4 * len(strings), 0)
    return chunk(0x0001, hdr, b''.join(struct.pack('<I', o) for o in offs) + data)

def axml(root):
    """root: (tag, [(name, type, value)], [children]); all attrs in the android namespace except 'package'."""
    res_names = []; others = []
    def walk(n):
        tag, attrs, kids = n
        others.append(tag)
        for a in attrs:
            if a[0] in A: res_names.append(a[0])
            else: others.append(a[0])
            if a[1] == T_STR: others.append(a[2])
        for k in kids: walk(k)
    walk(root)
    res_names = sorted(set(res_names), key=lambda x: A[x])
    pool = res_names + [s for s in dict.fromkeys(['android', ANDROID_NS] + others) if s not in res_names]
    si = {s: i for i, s in enumerate(pool)}
    body = bytearray()
    body += string_pool(pool)
    body += chunk(0x0180, b'', b''.join(struct.pack('<I', A[n]) for n in res_names))
    line = [1]
    def node(typ, extra):
        line[0] += 1
        return chunk(typ, struct.pack('<II', line[0], 0xffffffff), extra, 16)
    body += node(0x0100, struct.pack('<II', si['android'], si[ANDROID_NS]))
    def emit(n):
        tag, attrs, kids = n
        attrs = sorted(attrs, key=lambda a: A.get(a[0], 0))
        ab = bytearray()
        for name, typ, val in attrs:
            ns = si[ANDROID_NS] if name in A else 0xffffffff
            if typ == T_STR: raw, data = si[val], si[val]
            elif typ == T_BOOL: raw, data = 0xffffffff, 0xffffffff if val else 0
            else: raw, data = 0xffffffff, val
            ab += struct.pack('<IIIHBBI', ns, si[name], raw, 8, 0, typ, data)
        b = node(0x0102, struct.pack('<IIHHHHHH', 0xffffffff, si[tag], 0x14, 0x14, len(attrs), 0, 0, 0) + ab)
        for k in kids: b += emit(k)
        return b + node(0x0103, struct.pack('<II', 0xffffffff, si[tag]))
    body += emit(root)
    body += node(0x0101, struct.pack('<II', si['android'], si[ANDROID_NS]))
    return chunk(0x0003, b'', bytes(body))

ICON_ID = 0x7f020000  # mipmap/ic_launcher
MANIFEST = axml(('manifest', [('package', T_STR, PKG), ('versionCode', T_DEC, VERSION_CODE), ('versionName', T_STR, VERSION_NAME)], [
    ('uses-sdk', [('minSdkVersion', T_DEC, 26), ('targetSdkVersion', T_DEC, 34)], []),
    ('uses-permission', [('name', T_STR, READ_CAL)], []),
    ('application', [('label', T_STR, 'Classbook'), ('icon', T_REF, ICON_ID), ('allowBackup', T_BOOL, True)], [
        ('activity', [('name', T_STR, PKG + '.MainActivity'), ('exported', T_BOOL, True),
                      ('screenOrientation', T_DEC, 1), ('configChanges', T_HEX, 0x1FB0),
                      ('windowSoftInputMode', T_HEX, 0x10)], [
            ('intent-filter', [], [
                ('action', [('name', T_STR, 'android.intent.action.MAIN')], []),
                ('category', [('name', T_STR, 'android.intent.category.LAUNCHER')], [])])])])]))
ADAPTIVE = axml(('adaptive-icon', [], [
    ('background', [('drawable', T_REF, 0x7f010000)], []),
    ('foreground', [('drawable', T_REF, 0x7f010001)], [])]))

# ============================================================ resources.arsc
FILES = {'bg': 'res/drawable-nodpi/ic_bg.png', 'fg': 'res/drawable-nodpi/ic_fg.png', 'xml': 'res/mipmap/ic_launcher.xml'}
def config(density=0):
    c = bytearray(64); struct.pack_into('<I', c, 0, 64); struct.pack_into('<H', c, 14, density); return bytes(c)
def type_chunk(tid, cfg, entries):  # entries: [(key_idx, global_string_idx)]
    n = len(entries); hs = 20 + len(cfg); start = hs + 4 * n
    offs, ent = bytearray(), bytearray()
    for k, g in entries:
        offs += struct.pack('<I', len(ent))
        ent += struct.pack('<HHI', 8, 0, k) + struct.pack('<HBBI', 8, 0, T_STR, g)
    hdr = struct.pack('<BBHII', tid, 0, 0, n, start) + cfg
    return chunk(0x0201, hdr, bytes(offs + ent))
def spec_chunk(tid, n):
    return chunk(0x0202, struct.pack('<BBHI', tid, 0, 0, n), b'\0\0\0\0' * n)
gstr = [FILES['bg'], FILES['fg'], FILES['xml']]
tstr, kstr = ['drawable', 'mipmap'], ['ic_bg', 'ic_fg', 'ic_launcher']
tpool, kpool = string_pool(tstr), string_pool(kstr)
types_blob = (spec_chunk(1, 2) + type_chunk(1, config(0xffff), [(0, 0), (1, 1)]) +
              spec_chunk(2, 1) + type_chunk(2, config(0), [(2, 2)]))
PKG_HDR = 288
name16 = PKG.encode('utf-16-le').ljust(256, b'\0')
pkg_hdr = struct.pack('<I', 0x7f) + name16 + struct.pack('<IIIII', PKG_HDR, len(tstr), PKG_HDR + len(tpool), len(kstr), 0)
package = chunk(0x0200, pkg_hdr, tpool + kpool + types_blob, PKG_HDR)
ARSC = chunk(0x0002, struct.pack('<I', 1), string_pool(gstr) + package)

# ============================================================ icons
from PIL import Image, ImageDraw
def glyph(S, k):
    im = Image.new('RGBA', (S, S), (0, 0, 0, 0)); d = ImageDraw.Draw(im)
    w = S * k * 0.62; h = S * k * 0.5; cx = S / 2; cy = S / 2 + S * 0.02 * k / 0.78; u = S * k / 0.78
    left = [(cx - w / 2, cy - h / 2 + u * 0.03), (cx, cy - h / 2 + u * 0.07), (cx, cy + h / 2), (cx - w / 2, cy + h / 2 - u * 0.04)]
    right = [(cx, cy - h / 2 + u * 0.07), (cx + w / 2, cy - h / 2 + u * 0.03), (cx + w / 2, cy + h / 2 - u * 0.04), (cx, cy + h / 2)]
    d.polygon(left, fill='#ffffff'); d.polygon(right, fill='#dfe6fa')
    t = [(cx + w * 0.08, cy + h * 0.02), (cx + w * 0.2, cy + h * 0.16), (cx + w * 0.4, cy - h * 0.16)]
    d.line(t, fill='#e0115f', width=int(u * 0.045), joint='curve')
    for p in (t[0], t[2]): r = u * 0.0225; d.ellipse([p[0] - r, p[1] - r, p[0] + r, p[1] + r], fill='#e0115f')
    for i in range(3):
        y = cy - h * 0.18 + i * h * 0.2; d.line([(cx - w * 0.38, y), (cx - w * 0.1, y + u * 0.008)], fill='#9fb0dc', width=int(u * 0.035))
    return im
def png(im):
    b = io.BytesIO(); im.save(b, 'PNG', optimize=True); return b.getvalue()
SZ = 432
fg = glyph(SZ * 4, 0.56).resize((SZ, SZ), Image.LANCZOS)          # stays inside the 66dp safe zone
bg = Image.new('RGBA', (SZ, SZ), '#0b1f4b')

# ============================================================ zip + sign
HTML = open(os.path.join(ROOT, 'app', 'index.html'), 'rb').read()
entries = [('AndroidManifest.xml', MANIFEST, True), ('classes.dex', DEX, True), ('resources.arsc', ARSC, False),
           (FILES['bg'], png(bg), False), (FILES['fg'], png(fg), False), (FILES['xml'], ADAPTIVE, True),
           ('assets/index.html', HTML, True)]

def build_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as z:
        for name, data, deflate in entries:
            zi = zipfile.ZipInfo(name, date_time=(2026, 12, 5, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED if deflate else zipfile.ZIP_STORED
            zi.create_system = 0
            if not deflate:  # 4-byte align stored data (required for resources.arsc on targetSdk 30+)
                hdr_end = buf.tell() + 30 + len(name.encode())
                pad = (-(hdr_end + 6)) % 4
                zi.extra = struct.pack('<HHH', 0xD935, 2 + pad, 4) + b'\0' * pad
            z.writestr(zi, data)
    return buf.getvalue()

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
KEY = os.path.join(ROOT, 'signing-key', 'signing-key.pem')  # made on first build; keep it private, never commit it
CERT = os.path.join(ROOT, 'signing-key', 'signing-cert.der')
os.makedirs(os.path.dirname(KEY), exist_ok=True)
if os.path.exists(KEY):
    key = serialization.load_pem_private_key(open(KEY, 'rb').read(), None); cert_der = open(CERT, 'rb').read()
else:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Classbook'), x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'Classbook')])
    now = datetime.datetime(2026, 12, 1, tzinfo=datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=365 * 30)).sign(key, hashes.SHA256()))
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    open(KEY, 'wb').write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    open(CERT, 'wb').write(cert_der)

u32 = lambda n: struct.pack('<I', n); u64 = lambda n: struct.pack('<Q', n); lp = lambda b: u32(len(b)) + b
def apk_digest(sec1, sec3, sec4):
    digs = []
    for sec in (sec1, sec3, sec4):
        for i in range(0, len(sec), 1 << 20):
            c = sec[i:i + (1 << 20)]; digs.append(hashlib.sha256(b'\xa5' + u32(len(c)) + c).digest())
    return hashlib.sha256(b'\x5a' + u32(len(digs)) + b''.join(digs)).digest()
def sign_v2(apk):
    eocd = apk.rfind(b'PK\x05\x06'); cd_size, cd_off = struct.unpack('<II', apk[eocd + 12:eocd + 20])
    assert cd_off + cd_size == eocd
    sec1, sec3, sec4 = apk[:cd_off], apk[cd_off:eocd], apk[eocd:]
    ALG = 0x0103  # RSASSA-PKCS1-v1_5 with SHA2-256
    signed = lp(lp(u32(ALG) + lp(apk_digest(sec1, sec3, sec4)))) + lp(lp(cert_der)) + lp(b'')
    sig = key.sign(signed, padding.PKCS1v15(), hashes.SHA256())
    pub = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    signer = lp(signed) + lp(lp(u32(ALG) + lp(sig))) + lp(pub)
    value = lp(lp(signer))
    pair = u64(4 + len(value)) + u32(0x7109871a) + value
    size = len(pair) + 8 + 16
    block = u64(size) + pair + u64(size) + b'APK Sig Block 42'
    return sec1 + block + sec3 + sec4[:16] + u32(cd_off + len(block)) + sec4[20:]

unsigned = build_zip()
APK = sign_v2(unsigned)
open(f'{OUT}/Classbook.apk', 'wb').write(APK)
open(f'{OUT}/classes.dex', 'wb').write(DEX)
open(f'{OUT}/AndroidManifest.bin', 'wb').write(MANIFEST)
open(f'{OUT}/resources.arsc', 'wb').write(ARSC)
open(f'{OUT}/ic_launcher.bin', 'wb').write(ADAPTIVE)
fg.save(f'{OUT}/icon_fg.png'); bg.save(f'{OUT}/icon_bg.png')
print('APK bytes', len(APK), 'dex', len(DEX))
