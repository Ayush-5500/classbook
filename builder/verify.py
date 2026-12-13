"""Independent checker for Classbook.apk: parses everything back from bytes (no shared code with build.py)."""
import struct, zlib, hashlib, zipfile, io, sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

APK = open(sys.argv[1], 'rb').read()
problems = []
def check(cond, msg):
    if not cond: problems.append(msg)

def uleb(b, o):
    r = s = 0
    while True:
        x = b[o]; o += 1; r |= (x & 0x7f) << s; s += 7
        if not x & 0x80: return r, o

# ------------------------------------------------------------------ zip
z = zipfile.ZipFile(io.BytesIO(APK))
names = z.namelist()
print('ZIP entries:', names)
for n in ['AndroidManifest.xml', 'classes.dex', 'resources.arsc', 'assets/index.html']:
    check(n in names, f'missing {n}')
for zi in z.infolist():
    lh = zi.header_offset
    nl, el = struct.unpack('<HH', APK[lh + 26:lh + 30])
    data_off = lh + 30 + nl + el
    if zi.compress_type == 0:
        check(data_off % 4 == 0, f'{zi.filename} stored but not 4-byte aligned ({data_off})')
    check(z.read(zi.filename) is not None, f'cannot read {zi.filename}')
check(z.getinfo('resources.arsc').compress_type == 0, 'resources.arsc must be stored')
print('zip CRC test:', z.testzip())

# ------------------------------------------------------------------ v2 signature
eocd = APK.rfind(b'PK\x05\x06')
cd_size, cd_off = struct.unpack('<II', APK[eocd + 12:eocd + 20])
check(APK[cd_off - 16:cd_off] == b'APK Sig Block 42', 'signing block magic not right before central directory')
size2 = struct.unpack('<Q', APK[cd_off - 24:cd_off - 16])[0]
blk_start = cd_off - size2 - 8
size1 = struct.unpack('<Q', APK[blk_start:blk_start + 8])[0]
check(size1 == size2, 'signing block sizes differ')
o = blk_start + 8; v2 = None
while o < cd_off - 24:
    ln = struct.unpack('<Q', APK[o:o + 8])[0]; pid = struct.unpack('<I', APK[o + 8:o + 12])[0]
    if pid == 0x7109871a: v2 = APK[o + 12:o + 8 + ln]
    o += 8 + ln
check(v2 is not None, 'no v2 block')
def lpr(b, o): n = struct.unpack('<I', b[o:o + 4])[0]; return b[o + 4:o + 4 + n], o + 4 + n
signers, _ = lpr(v2, 0); signer, _ = lpr(signers, 0)
signed, p = lpr(signer, 0); sigs, p = lpr(signer, p); pub, p = lpr(signer, p)
digs, q = lpr(signed, 0); certs, q = lpr(signed, q)
d0, _ = lpr(digs, 0); alg = struct.unpack('<I', d0[:4])[0]; digest, _ = lpr(d0, 4)
c0, _ = lpr(certs, 0); cert = x509.load_der_x509_certificate(c0)
s0, _ = lpr(sigs, 0); salg = struct.unpack('<I', s0[:4])[0]; sig, _ = lpr(s0, 4)
check(alg == 0x0103 and salg == 0x0103, 'unexpected algorithm')
from cryptography.hazmat.primitives import serialization
check(cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) == pub, 'cert key != signer key')
try:
    cert.public_key().verify(sig, signed, padding.PKCS1v15(), hashes.SHA256()); print('v2 signature: valid')
except Exception as e: problems.append('signature invalid: %r' % e)
# recompute content digest: sections 1, 3, 4 with EOCD's CD offset pointing at the signing block
sec1, sec3 = APK[:blk_start], APK[cd_off:eocd]
sec4 = bytearray(APK[eocd:]); sec4[16:20] = struct.pack('<I', blk_start)
chunks = []
for sec in (sec1, sec3, bytes(sec4)):
    for i in range(0, len(sec), 1 << 20):
        c = sec[i:i + (1 << 20)]; chunks.append(hashlib.sha256(b'\xa5' + struct.pack('<I', len(c)) + c).digest())
top = hashlib.sha256(b'\x5a' + struct.pack('<I', len(chunks)) + b''.join(chunks)).digest()
check(top == digest, 'content digest mismatch'); print('v2 content digest:', 'matches' if top == digest else 'MISMATCH')
print('signer cert:', cert.subject.rfc4514_string(), cert.not_valid_after_utc.date())

# ------------------------------------------------------------------ binary XML
def parse_pool(b, o):
    typ, hs, sz = struct.unpack('<HHI', b[o:o + 8]); assert typ == 1
    cnt, scnt, flags, sstart, _ = struct.unpack('<IIIII', b[o + 8:o + 28])
    out = []
    for i in range(cnt):
        so = struct.unpack('<I', b[o + 28 + 4 * i:o + 32 + 4 * i])[0]; p = o + sstart + so
        if flags & 0x100:
            n = b[p]; p += 1 + (1 if b[p] & 0x80 else 0); n2 = b[p]; p += 1; out.append(b[p:p + n2].decode())
        else:
            n = struct.unpack('<H', b[p:p + 2])[0]; out.append(b[p + 2:p + 2 + 2 * n].decode('utf-16-le'))
            check(b[p + 2 + 2 * n:p + 4 + 2 * n] == b'\0\0', 'string not terminated')
    return out, o + sz

def dump_axml(b, label):
    typ, hs, sz = struct.unpack('<HHI', b[:8]); check(typ == 3 and sz == len(b), f'{label}: bad xml header')
    strings, o = parse_pool(b, 8); resmap = []
    depth = 0; lines = []
    while o < len(b):
        typ, hs, sz = struct.unpack('<HHI', b[o:o + 8]); body = b[o + hs:o + sz]
        if typ == 0x0180: resmap = list(struct.unpack('<%dI' % ((sz - 8) // 4), b[o + 8:o + sz]))
        elif typ == 0x0102:
            ns, name, ast, asz, acnt = struct.unpack('<IIHHH', body[:14])
            attrs = []; prev = -1
            for i in range(acnt):
                a = body[ast + i * asz: ast + (i + 1) * asz]
                ans, an, raw, vs, r0, dt, data = struct.unpack('<IIIHBBI', a)
                rid = resmap[an] if an < len(resmap) else 0
                check(rid >= prev, f'{label}: attributes not sorted by resource id'); prev = rid
                val = strings[data] if dt == 3 else ('@0x%08x' % data if dt == 1 else ('true' if data else 'false') if dt == 0x12 else hex(data) if dt == 0x11 else data)
                attrs.append(f'{"android:" if ans != 0xffffffff else ""}{strings[an]}{"(0x%08x)" % rid if rid else ""}={val!r}')
            lines.append('  ' * depth + f'<{strings[name]} ' + ' '.join(attrs) + '>'); depth += 1
        elif typ == 0x0103: depth -= 1
        o += sz
    check(depth == 0, f'{label}: unbalanced')
    print(f'--- {label}'); print('\n'.join(lines))
dump_axml(z.read('AndroidManifest.xml'), 'AndroidManifest.xml')
dump_axml(z.read('res/mipmap/ic_launcher.xml'), 'res/mipmap/ic_launcher.xml')

# ------------------------------------------------------------------ resources.arsc
b = z.read('resources.arsc')
typ, hs, sz = struct.unpack('<HHI', b[:8]); check(typ == 2 and sz == len(b), 'arsc header');
gstr, o = parse_pool(b, hs)
ptyp, phs, psz = struct.unpack('<HHI', b[o:o + 8]); check(ptyp == 0x200, 'package chunk')
pid = struct.unpack('<I', b[o + 8:o + 12])[0]; pname = b[o + 12:o + 268].decode('utf-16-le').rstrip('\0')
tso, lpt, kso, lpk = struct.unpack('<IIII', b[o + 268:o + 284])
tnames, _ = parse_pool(b, o + tso); knames, _ = parse_pool(b, o + kso)
print('--- resources.arsc package', hex(pid), pname)
c = o + phs; c = max(c, o + kso); _, c = parse_pool(b, o + kso)
while c < o + psz:
    t, h, s = struct.unpack('<HHI', b[c:c + 8])
    if t == 0x0201:
        tid, fl, _, n, est = struct.unpack('<BBHII', b[c + 8:c + 20]); dens = struct.unpack('<H', b[c + 34:c + 36])[0]
        for i in range(n):
            eo = struct.unpack('<I', b[c + h + 4 * i:c + h + 4 * i + 4])[0]; e = c + est + eo
            esz, efl, key = struct.unpack('<HHI', b[e:e + 8]); vs, r0, dt, data = struct.unpack('<HBBI', b[e + 8:e + 16])
            rid = (pid << 24) | (tid << 16) | i
            path = gstr[data]
            print(f'  0x{rid:08x} {tnames[tid - 1]}/{knames[key]} density={dens:#x} -> {path}')
            check(path in names, f'resource file missing: {path}')
    c += s

# ------------------------------------------------------------------ DEX
d = z.read('classes.dex')
check(d[:8] == b'dex\n035\0', 'dex magic')
check(struct.unpack('<I', d[8:12])[0] == zlib.adler32(d[12:]) & 0xffffffff, 'dex checksum')
check(d[12:32] == hashlib.sha1(d[32:]).digest(), 'dex sha1')
H = struct.unpack('<8I', d[32:64]) + struct.unpack('<12I', d[64:112])
fsize, hsize, endian, _, _, map_off, ns, so_, nt, to_, np_, po_, nf, fo_, nm, mo_, nc, co_, dsize, doff = H
check(fsize == len(d) and hsize == 0x70 and endian == 0x12345678, 'dex header fields')
check(doff + dsize == len(d) and dsize % 4 == 0, 'data section bounds')
S = []
for i in range(ns):
    off = struct.unpack('<I', d[so_ + 4 * i:so_ + 4 * i + 4])[0]; n, p = uleb(d, off); e = d.index(b'\0', p)
    s = d[p:e].decode(); check(len(s) == n, 'string len'); S.append(s)
check(S == sorted(S) and len(set(S)) == len(S), 'strings not sorted/unique')
T = [S[struct.unpack('<I', d[to_ + 4 * i:to_ + 4 * i + 4])[0]] for i in range(nt)]
check([S.index(t) for t in T] == sorted(S.index(t) for t in T), 'types not sorted')
def tlist(off):
    if not off: return []
    n = struct.unpack('<I', d[off:off + 4])[0]; check(off % 4 == 0, 'type_list align')
    return [T[struct.unpack('<H', d[off + 4 + 2 * i:off + 6 + 2 * i])[0]] for i in range(n)]
P = []
for i in range(np_):
    sh, rt, pa = struct.unpack('<III', d[po_ + 12 * i:po_ + 12 * i + 12]); params = tlist(pa)
    exp = ''.join('L' if x[0] in 'L[' else x for x in [T[rt]] + params)
    check(S[sh] == exp, f'shorty mismatch {S[sh]} vs {exp}'); P.append((T[rt], params))
F = [(T[c], S[n], T[t]) for c, t, n in (struct.unpack('<HHI', d[fo_ + 8 * i:fo_ + 8 * i + 8]) for i in range(nf))]
M = [(T[c], S[n], P[p]) for c, p, n in (struct.unpack('<HHI', d[mo_ + 8 * i:mo_ + 8 * i + 8]) for i in range(nm))]
check(len(set(map(repr, M))) == len(M), 'duplicate method ids')
# map list
mcount = struct.unpack('<I', d[map_off:map_off + 4])[0]; prev = -1
for i in range(mcount):
    t, _, cnt, off = struct.unpack('<HHII', d[map_off + 4 + 12 * i:map_off + 16 + 12 * i]); check(off > prev, 'map not ascending'); prev = off
print(f'--- classes.dex: {ns} strings, {nt} types, {np_} protos, {nf} fields, {nm} methods, {nc} class')

FMT = {0x0e: ('return-void', 1, ''), 0x0f: ('return', 1, 'AA'), 0x11: ('return-object', 1, 'AA'), 0x0a: ('move-result', 1, 'AA'),
       0x0c: ('move-result-object', 1, 'AA'), 0x12: ('const/4', 1, 'nA'), 0x13: ('const/16', 2, 'AAs'), 0x14: ('const', 3, 'AAi'),
       0x1a: ('const-string', 2, 'AAstr'), 0x22: ('new-instance', 2, 'AAtype'), 0x23: ('new-array', 2, 'BAtype'),
       0x52: ('iget', 2, 'BAfield'), 0x54: ('iget-object', 2, 'BAfield'), 0x59: ('iput', 2, 'BAfield'), 0x5b: ('iput-object', 2, 'BAfield'),
       0x33: ('if-ne', 2, 'BAt'), 0x34: ('if-lt', 2, 'BAt'), 0x4d: ('aput-object', 2, 'aput'), 0xd8: ('add-int/lit8', 2, 'lit8'), 0x72: ('invoke-interface', 3, 'inv'), 0x38: ('if-eqz', 2, 'AAt'), 0x39: ('if-nez', 2, 'AAt'), 0x3d: ('if-lez', 2, 'AAt'), 0x29: ('goto/16', 2, 't'),
       0x6e: ('invoke-virtual', 3, 'inv'), 0x6f: ('invoke-super', 3, 'inv'), 0x70: ('invoke-direct', 3, 'inv'), 0x71: ('invoke-static', 3, 'inv')}

# minimal framework knowledge for type-flow checks
SUPER = {'Lapp/classbook/student/MainActivity;': 'Landroid/app/Activity;', 'Landroid/app/Activity;': 'Landroid/content/ContextWrapper;',
         'Landroid/content/ContextWrapper;': 'Landroid/content/Context;', 'Landroid/content/Context;': 'Ljava/lang/Object;',
         'Landroid/webkit/WebView;': 'Landroid/view/View;', 'Landroid/view/View;': 'Ljava/lang/Object;',
         'Ljava/io/FileInputStream;': 'Ljava/io/InputStream;', 'Ljava/io/FileOutputStream;': 'Ljava/io/OutputStream;',
         'Ljava/io/ByteArrayOutputStream;': 'Ljava/io/OutputStream;'}
IFACES = {'Lapp/classbook/student/MainActivity;': {'Ljava/lang/Runnable;'}}
def assignable(src, dst):
    if src == 'null': return True
    if dst == 'Ljava/lang/Object;': return src.startswith(('L', '['))
    if dst in ('Ljava/lang/Runnable;', 'Landroid/webkit/ValueCallback;'): return src.startswith('L')  # interfaces: verifier is lenient
    t = src
    while t:
        if t == dst: return True
        t = SUPER.get(t)
    return False

def check_method(cls, name, proto, static, code_off):
    regs, ins, outs, tries, dbg, isz = struct.unpack('<HHHHII', d[code_off:code_off + 16])
    check(code_off % 4 == 0, 'code item align')
    insns = struct.unpack('<%dH' % isz, d[code_off + 16:code_off + 16 + 2 * isz])
    exp_ins = len(proto[1]) + (0 if static else 1); check(ins == exp_ins, f'{name}: ins_size')
    # decode
    pc = 0; ops = {}; maxargs = 0
    while pc < isz:
        w = insns[pc]; op = w & 0xff; check(op in FMT, f'{name}: unknown opcode {op:#x} at {pc}')
        mn, sz, kind = FMT[op]; ops[pc] = (op, w, insns[pc + 1:pc + sz]); pc += sz
    check(pc == isz, f'{name}: insns overrun')
    # tries
    tlist_ = []
    to = code_off + 16 + 2 * isz + (2 if (tries and isz % 2) else 0)
    hbase = to + 8 * tries
    for i in range(tries):
        st, cnt, hoff = struct.unpack('<IHH', d[to + 8 * i:to + 8 * i + 8])
        size_, p = uleb(d, hbase + hoff); check(size_ == 0, 'expected catch-all only')
        h, _ = uleb(d, p); check(st in ops and h in ops and (st + cnt in ops or st + cnt == isz), f'{name}: try/handler not on boundary')
        tlist_.append((st, st + cnt, h))
    # type flow
    params = ([] if static else [cls]) + proto[1]
    init = {regs - ins + i: (t if not (i == 0 and not static and name == '<init>') else 'uninit-this') for i, t in enumerate(params)}
    states = {0: init}; work = [0]; last_ret = {}
    def merge(pc2, st):
        if pc2 not in states: states[pc2] = dict(st); work.append(pc2); return
        cur = states[pc2]; new = {r: (cur[r] if cur[r] == st.get(r) else 'I' if {cur[r], st.get(r)} <= {'I', 'null'} else ('ref' if cur[r] not in ('I', 'Z', 'conflict') and st.get(r) not in (None, 'I', 'Z', 'conflict') else 'conflict')) for r in cur}
        if new != cur: states[pc2] = new; work.append(pc2)
    lines = []
    while work:
        pc = work.pop(); st = dict(states[pc]); op, w, rest = ops[pc]; mn, sz, kind = FMT[op]
        A8 = (w >> 8) & 0xff; A4 = (w >> 8) & 0xf; B4 = (w >> 12) & 0xf
        def need(r, cat):
            t = st.get(r); check(r < regs, f'{name}@{pc}: register v{r} out of range')
            if cat == 'I': check(t in ('I', 'Z', 'null'), f'{name}@{pc}: v{r} should be int, is {t}')
            else: check(t is not None and t not in ('I', 'Z', 'conflict') and not str(t).startswith('uninit'), f'{name}@{pc}: v{r} should be initialized ref, is {t}')
            return t
        nxt = [pc + sz]
        if mn == 'return-void': check(proto[0] == 'V', f'{name}: return-void in non-void'); nxt = []
        elif mn == 'return': need(A8, 'I'); check(proto[0] in ('I', 'Z'), f'{name}: return type'); nxt = []
        elif mn == 'return-object': need(A8, 'L'); check(proto[0][0] in 'L[', f'{name}: return-object type'); nxt = []
        elif mn in ('move-result', 'move-result-object'):
            check(last_ret.get(pc) is not None, f'{name}@{pc}: move-result without preceding invoke result')
            rt = last_ret.get(pc); check((mn == 'move-result') == (rt in ('I', 'Z')), f'{name}@{pc}: move-result kind mismatch {rt}')
            st[A8] = rt
        elif mn == 'const/4': v = (A4 ^ 0) if False else (w >> 12) & 0xf; v = v - 16 if v > 7 else v; st[A4] = 'null' if v == 0 else 'I'
        elif mn in ('const/16', 'const'): st[A8] = 'I'
        elif mn == 'const-string': st[A8] = 'Ljava/lang/String;'
        elif mn == 'new-instance': st[A8] = 'uninit:' + T[rest[0]] + f'@{pc}'
        elif mn == 'new-array': need(B4, 'I'); st[A4] = T[rest[0]]
        elif mn in ('iget', 'iget-object', 'iput', 'iput-object'):
            f = F[rest[0]]; obj = need(B4, 'L'); check(assignable(obj, f[0]), f'{name}@{pc}: field owner')
            if mn.startswith('iget'): st[A4] = f[2]; check((mn == 'iget') == (f[2] in 'IZ'), f'{name}@{pc}: iget kind')
            else:
                if f[2] in 'IZ': need(A4, 'I')
                else: t = need(A4, 'L') if st.get(A4) != 'null' else 'null'; check(assignable(t, f[2]), f'{name}@{pc}: iput type {t} -> {f[2]}')
        elif mn in ('if-eqz', 'if-nez', 'if-lez'):
            t = st.get(A8); check(t is not None and t != 'conflict', f'{name}@{pc}: if on undefined v{A8}')
            nxt.append(pc + (rest[0] - 65536 if rest[0] > 32767 else rest[0]))
        elif mn == 'aput-object':
            arr = need(rest[0] & 0xff, 'L'); need(rest[0] >> 8, 'I'); val = st.get(A8); check(val == 'null' or (arr.startswith('[') and assignable(val, arr[1:])), f'{name}@{pc}: aput-object {val} into {arr}')
        elif mn == 'add-int/lit8': need(rest[0] & 0xff, 'I'); st[A8] = 'I'
        elif mn in ('if-ne', 'if-lt'): need(A4, 'I'); need(B4, 'I'); nxt.append(pc + (rest[0] - 65536 if rest[0] > 32767 else rest[0]))
        elif mn == 'goto/16': nxt = [pc + (rest[0] - 65536 if rest[0] > 32767 else rest[0])]
        elif kind == 'inv':
            cnt = w >> 12; g = (w >> 8) & 0xf; r = rest[1]; regsl = [r & 0xf, (r >> 4) & 0xf, (r >> 8) & 0xf, (r >> 12) & 0xf, g][:cnt]
            mcls, mname, (mret, mparams) = M[rest[0]]; maxargs = max(maxargs, cnt)
            argt = ([] if mn == 'invoke-static' else [mcls]) + mparams
            check(len(argt) == cnt, f'{name}@{pc}: arg count for {mname}')
            for k, (rr, tt) in enumerate(zip(regsl, argt)):
                cur = st.get(rr); check(rr < regs, f'{name}@{pc}: reg range')
                if k == 0 and mn != 'invoke-static' and mname == '<init>':
                    check(str(cur).startswith('uninit'), f'{name}@{pc}: <init> on initialized v{rr}')
                    base = cur.split(':')[1].split('@')[0] if cur.startswith('uninit:') else cls
                    check(base == mcls or (cur == 'uninit-this' and mcls == SUPER.get(cls)), f'{name}@{pc}: <init> class mismatch {base} vs {mcls}')
                    for rr2 in list(st):
                        if st[rr2] == cur: st[rr2] = base if cur != 'uninit-this' else cls
                elif tt in ('I', 'Z'): need(rr, 'I')
                else:
                    check(cur is not None and cur not in ('I', 'Z', 'conflict') and not str(cur).startswith('uninit'), f'{name}@{pc}: arg v{rr} for {mname} is {cur}')
                    check(assignable(cur, tt) or (k == 0 and mn == 'invoke-super' and assignable(cls, tt)), f'{name}@{pc}: {cur} not assignable to {tt} for {mname}')
            if mret != 'V': last_ret[pc + sz] = mret if mret in ('I', 'Z') else mret
        for n2 in nxt:
            check(n2 in ops, f'{name}@{pc}: branch target {n2} not an instruction');
            if n2 in ops: merge(n2, st)
        for (a, e, h) in tlist_:
            if a <= pc < e and (kind == 'inv' or mn in ('aput-object', 'new-instance', 'new-array', 'iget', 'iget-object', 'iput', 'iput-object', 'const-string')):
                merge(h, {k: v for k, v in states[pc].items()})
    check(outs >= maxargs, f'{name}: outs_size {outs} < {maxargs}')
    check(set(states) == set(ops), f'{name}: unreachable instructions {sorted(set(ops) - set(states))}')
    # pretty print
    for pc in sorted(ops):
        op, w, rest = ops[pc]; mn, sz, kind = FMT[op]
        if kind == 'inv':
            cnt = w >> 12; r = rest[1]; regsl = [r & 0xf, (r >> 4) & 0xf, (r >> 8) & 0xf, (r >> 12) & 0xf, (w >> 8) & 0xf][:cnt]
            mc, mnm, (mr, mp) = M[rest[0]]; arg = '{' + ','.join(f'v{x}' for x in regsl) + f'}} {mc}->{mnm}({"".join(mp)}){mr}'
        elif kind == 'AAstr': arg = f'v{(w >> 8) & 0xff}, "{S[rest[0]]}"'
        elif kind == 'AAtype': arg = f'v{(w >> 8) & 0xff}, {T[rest[0]]}'
        elif kind == 'BAfield': f = F[rest[0]]; arg = f'v{(w >> 8) & 0xf}, v{(w >> 12) & 0xf}, {f[1]}'
        elif kind == 'BAtype': arg = f'v{(w >> 8) & 0xf}, v{(w >> 12) & 0xf}, {T[rest[0]]}'
        elif kind in ('AAt', 'BAt', 't'): off = rest[0] - 65536 if rest[0] > 32767 else rest[0]; arg = f'-> {pc + off}'
        elif kind == 'AAi': arg = f'v{(w >> 8) & 0xff}, {rest[0] | rest[1] << 16:#010x}'
        elif kind == 'nA': v = (w >> 12) & 0xf; arg = f'v{(w >> 8) & 0xf}, {v - 16 if v > 7 else v}'
        elif kind == 'aput': arg = f'v{(w >> 8) & 0xff}, v{rest[0] & 0xff}[v{rest[0] >> 8}]'
        elif kind == 'lit8': arg = f'v{(w >> 8) & 0xff}, v{rest[0] & 0xff}, {rest[0] >> 8}'
        elif kind == 'AAs': arg = f'v{(w >> 8) & 0xff}, {rest[0]}'
        elif kind == 'AA': arg = f'v{(w >> 8) & 0xff}'
        else: arg = ''
        lines.append(f'    {pc:4d}: {mn} {arg}')
    return regs, lines, tlist_

# class defs + class data + annotations
for ci in range(nc):
    cidx, acc, sup, ifo, src, ann, cdo, sv = struct.unpack('<8I', d[co_ + 32 * ci:co_ + 32 * ci + 32])
    cls = T[cidx]; print(f'class {cls} extends {T[sup]} implements {tlist(ifo)}')
    SUPER[cls] = T[sup]; IFACES[cls] = set(tlist(ifo))
    annotated = set()
    if ann:
        ca, fs, ms, ps = struct.unpack('<4I', d[ann:ann + 16])
        for i in range(ms):
            mi, so2 = struct.unpack('<II', d[ann + 16 + 8 * i:ann + 24 + 8 * i]); n = struct.unpack('<I', d[so2:so2 + 4])[0]
            for j in range(n):
                ao = struct.unpack('<I', d[so2 + 4 + 4 * j:so2 + 8 + 4 * j])[0]; vis = d[ao]; ti, p = uleb(d, ao + 1); ne, p = uleb(d, p)
                check(vis == 1 and T[ti] == 'Landroid/webkit/JavascriptInterface;' and ne == 0, 'annotation contents')
            annotated.add(M[mi][1])
    o = cdo; sf, inf, dm, vm = [uleb(d, o)[0] for _ in range(1)] + [0, 0, 0]
    sf, o = uleb(d, cdo); inf, o = uleb(d, o); dm, o = uleb(d, o); vm, o = uleb(d, o)
    fi = 0
    for i in range(sf + inf): df, o = uleb(d, o); fa, o = uleb(d, o); fi += df; print('  field', F[fi][1], F[fi][2])
    for group, cntm in (('direct', dm), ('virtual', vm)):
        mi = 0
        for i in range(cntm):
            dmi, o = uleb(d, o); fl, o = uleb(d, o); co2, o = uleb(d, o); mi += dmi
            mc, mnm, proto = M[mi]; check(mc == cls, 'method class')
            regs, lines, tl = check_method(cls, mnm, proto, bool(fl & 0x8), co2)
            print(f'  {group} {mnm}({"".join(proto[1])}){proto[0]} flags={fl:#x} regs={regs}{" @JavascriptInterface" if mnm in annotated else ""}{" tries=" + str(tl) if tl else ""}')
            print('\n'.join(lines))

# every framework class/method referenced (for review)
print('--- external references:')
for mc, mnm, (mr, mp) in M:
    if not mc.startswith('Lapp/'): print('   ', mc + '->' + mnm + '(' + ''.join(mp) + ')' + mr)

print('\nPROBLEMS:' if problems else '\nALL CHECKS PASSED')
for p in problems: print(' -', p)
