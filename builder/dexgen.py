"""Tiny DEX (Dalvik executable) writer for Classbook's single Activity.

Everything here is written by hand against the public DEX format spec:
https://source.android.com/docs/core/runtime/dex-format
"""
import struct, hashlib, zlib

def uleb(n):
    out = bytearray()
    while True:
        b = n & 0x7f; n >>= 7
        if n: out.append(b | 0x80)
        else: out.append(b); return bytes(out)

def mutf8(s):
    # ASCII-only strings in this app; MUTF-8 == ASCII here.
    assert all(ord(c) < 0x80 and c != '\0' for c in s), s
    return uleb(len(s)) + s.encode('ascii') + b'\0'

def shorty_char(d):
    return 'L' if d[0] in 'L[' else d[0]

def pad4(b):
    while len(b) % 4: b.append(0)

# ---------------------------------------------------------------- assembler
OPS = {
    'return-void': (0x0e, 1), 'return': (0x0f, 1), 'return-object': (0x11, 1),
    'move-result': (0x0a, 1), 'move-result-object': (0x0c, 1),
    'const4': (0x12, 1), 'const16': (0x13, 2), 'const': (0x14, 3),
    'const-string': (0x1a, 2), 'new-instance': (0x22, 2), 'new-array': (0x23, 2),
    'iget': (0x52, 2), 'iget-object': (0x54, 2), 'iput': (0x59, 2), 'iput-object': (0x5b, 2),
    'if-ne': (0x33, 2), 'if-lt': (0x34, 2), 'aput-object': (0x4d, 2), 'add-int/lit8': (0xd8, 2), 'invoke-interface': (0x72, 3), 'if-eqz': (0x38, 2), 'if-nez': (0x39, 2), 'if-lez': (0x3d, 2),
    'goto': (0x29, 2),  # goto/16
    'invoke-virtual': (0x6e, 3), 'invoke-super': (0x6f, 3), 'invoke-direct': (0x70, 3), 'invoke-static': (0x71, 3),
}

class Method:
    def __init__(self, cls, name, ret, params, flags, locals_, code, tries=(), annotated=False, static=False):
        self.cls, self.name, self.ret, self.params = cls, name, ret, tuple(params)
        self.flags, self.locals, self.code, self.tries = flags, locals_, code, list(tries)
        self.annotated, self.static = annotated, static
        self.ins = len(self.params) + (0 if static else 1)
        self.regs = self.locals + self.ins

    def reg(self, r):
        if r[0] == 'v': n = int(r[1:]); assert n < self.locals, (self.name, r)
        elif r[0] == 'p': n = self.locals + int(r[1:]); assert int(r[1:]) < self.ins, (self.name, r)
        else: raise ValueError(r)
        return n

class Dex:
    def __init__(self):
        self.strings, self.types, self.protos, self.fields, self.methods = set(), set(), set(), set(), set()
        self.classes = []

    def T(self, d): self.types.add(d); self.strings.add(d); return d
    def P(self, ret, params):
        self.T(ret); [self.T(p) for p in params]
        shorty = shorty_char(ret) + ''.join(shorty_char(p) for p in params)
        self.strings.add(shorty); self.protos.add((ret, tuple(params)))
    def F(self, f): cls, name, typ = f; self.T(cls); self.T(typ); self.strings.add(name); self.fields.add(f)
    def M(self, m): cls, name, ret, params = m; self.T(cls); self.strings.add(name); self.P(ret, params); self.methods.add((cls, name, ret, tuple(params)))

    def add_class(self, desc, sup, interfaces, fields, methods, annotation_type=None):
        self.T(desc); self.T(sup); [self.T(i) for i in interfaces]
        for f in fields: self.F(f)
        if annotation_type: self.T(annotation_type)
        for m in methods:
            self.M((m.cls, m.name, m.ret, m.params))
            for ins in m.code:
                op = ins[0]
                if op in ('const-string',): self.strings.add(ins[2])
                elif op in ('new-instance',): self.T(ins[2])
                elif op == 'new-array': self.T(ins[3])
                elif op in ('iget', 'iget-object', 'iput', 'iput-object'): self.F(ins[3])
                elif op.startswith('invoke-'): self.M(ins[2])
        self.classes.append(dict(desc=desc, sup=sup, interfaces=list(interfaces), fields=fields, methods=methods, ann=annotation_type))

    # ------------------------------------------------------------ build
    def build(self):
        strings = sorted(self.strings)
        sidx = {s: i for i, s in enumerate(strings)}
        types = sorted(self.types, key=lambda t: sidx[t])
        tidx = {t: i for i, t in enumerate(types)}
        protos = sorted(self.protos, key=lambda p: (tidx[p[0]], [tidx[x] for x in p[1]]))
        pidx = {p: i for i, p in enumerate(protos)}
        fields = sorted(self.fields, key=lambda f: (tidx[f[0]], sidx[f[1]], tidx[f[2]]))
        fidx = {f: i for i, f in enumerate(fields)}
        methods = sorted(self.methods, key=lambda m: (tidx[m[0]], sidx[m[1]], pidx[(m[2], m[3])]))
        midx = {m: i for i, m in enumerate(methods)}
        self.idx = dict(s=sidx, t=tidx, p=pidx, f=fidx, m=midx)
        self.tables = dict(strings=strings, types=types, protos=protos, fields=fields, methods=methods)

        HDR = 0x70
        off = HDR
        str_ids_off = off; off += 4 * len(strings)
        type_ids_off = off; off += 4 * len(types)
        proto_ids_off = off; off += 12 * len(protos)
        field_ids_off = off; off += 8 * len(fields)
        method_ids_off = off; off += 8 * len(methods)
        class_defs_off = off; off += 32 * len(self.classes)
        data_off = off
        assert data_off % 4 == 0

        data = bytearray()
        def here(): return data_off + len(data)
        maps = []  # (type, count, offset)

        # code items
        pad4(data); code_start = here(); code_offs = {}; n = 0
        for c in self.classes:
            for m in c['methods']:
                pad4(data); code_offs[id(m)] = here(); data += self.code_item(m); n += 1
        maps.append((0x2001, n, code_start))

        # type lists (proto params + interfaces), deduplicated
        tl_keys = sorted({p[1] for p in protos if p[1]} | {tuple(c['interfaces']) for c in self.classes if c['interfaces']},
                         key=lambda k: [tidx[x] for x in k])
        pad4(data); tl_start = here(); tl_offs = {}
        for k in tl_keys:
            pad4(data); tl_offs[k] = here()
            data += struct.pack('<I', len(k)) + b''.join(struct.pack('<H', tidx[x]) for x in k)
        if tl_keys: maps.append((0x1001, len(tl_keys), tl_start))

        # string data
        sd_start = here(); sd_offs = []
        for s in strings: sd_offs.append(here()); data += mutf8(s)
        maps.append((0x2002, len(strings), sd_start))

        # annotations: one annotation_item, one annotation_set_item, one directory per class
        ann_items = {}
        for c in self.classes:
            if c['ann'] and c['ann'] not in ann_items:
                ann_items[c['ann']] = here()
                data += bytes([0x01]) + uleb(tidx[c['ann']]) + uleb(0)  # VISIBILITY_RUNTIME, no elements
        if ann_items: maps.append((0x2004, len(ann_items), min(ann_items.values())))
        pad4(data)
        set_offs = {}
        if ann_items:
            set_start = here()
            for t, o in ann_items.items():
                pad4(data); set_offs[t] = here(); data += struct.pack('<II', 1, o)
            maps.append((0x1003, len(set_offs), set_start))
        dir_offs = {}; ndir = 0
        pad4(data); dir_start = here()
        for c in self.classes:
            am = sorted([m for m in c['methods'] if m.annotated], key=lambda m: midx[(m.cls, m.name, m.ret, m.params)])
            if not am: continue
            pad4(data); dir_offs[c['desc']] = here(); ndir += 1
            data += struct.pack('<IIII', 0, 0, len(am), 0)
            for m in am: data += struct.pack('<II', midx[(m.cls, m.name, m.ret, m.params)], set_offs[c['ann']])
        if ndir: maps.append((0x2006, ndir, dir_start))

        # class data
        cd_start = here(); cd_offs = {}
        for c in self.classes:
            cd_offs[c['desc']] = here()
            inst = sorted(c['fields'], key=lambda f: fidx[f])
            direct = sorted([m for m in c['methods'] if m.static or m.name == '<init>'], key=lambda m: midx[(m.cls, m.name, m.ret, m.params)])
            virt = sorted([m for m in c['methods'] if not (m.static or m.name == '<init>')], key=lambda m: midx[(m.cls, m.name, m.ret, m.params)])
            data += uleb(0) + uleb(len(inst)) + uleb(len(direct)) + uleb(len(virt))
            prev = 0
            for f in inst: i = fidx[f]; data += uleb(i - prev) + uleb(0); prev = i
            for group in (direct, virt):
                prev = 0
                for m in group:
                    i = midx[(m.cls, m.name, m.ret, m.params)]
                    data += uleb(i - prev) + uleb(m.flags) + uleb(code_offs[id(m)]); prev = i
        maps.append((0x2000, len(self.classes), cd_start))

        # map list
        pad4(data); map_off = here()
        allmaps = [(0x0000, 1, 0), (0x0001, len(strings), str_ids_off), (0x0002, len(types), type_ids_off),
                   (0x0003, len(protos), proto_ids_off), (0x0004, len(fields), field_ids_off),
                   (0x0005, len(methods), method_ids_off), (0x0006, len(self.classes), class_defs_off)] + maps + [(0x1000, 1, map_off)]
        allmaps = [m for m in allmaps if m[1]]
        allmaps.sort(key=lambda m: m[2])
        data += struct.pack('<I', len(allmaps))
        for t, cnt, o in allmaps: data += struct.pack('<HHII', t, 0, cnt, o)

        # id tables
        ids = bytearray()
        for i, s in enumerate(strings): ids += struct.pack('<I', sd_offs[i])
        for t in types: ids += struct.pack('<I', sidx[t])
        for p in protos:
            shorty = shorty_char(p[0]) + ''.join(shorty_char(x) for x in p[1])
            ids += struct.pack('<III', sidx[shorty], tidx[p[0]], tl_offs[p[1]] if p[1] else 0)
        for f in fields: ids += struct.pack('<HHI', tidx[f[0]], tidx[f[2]], sidx[f[1]])
        for m in methods: ids += struct.pack('<HHI', tidx[m[0]], pidx[(m[2], m[3])], sidx[m[1]])
        for c in self.classes:
            ids += struct.pack('<IIIIIIII', tidx[c['desc']], 0x0001, tidx[c['sup']],
                               tl_offs[tuple(c['interfaces'])] if c['interfaces'] else 0,
                               0xffffffff, dir_offs.get(c['desc'], 0), cd_offs[c['desc']], 0)
        assert HDR + len(ids) == data_off

        file_size = data_off + len(data)
        hdr = bytearray(b'dex\n035\0') + bytes(24)
        hdr += struct.pack('<IIIIIIII', file_size, HDR, 0x12345678, 0, 0, map_off, len(strings), str_ids_off)
        hdr += struct.pack('<IIIIIIIIIIII', len(types), type_ids_off, len(protos), proto_ids_off,
                           len(fields), field_ids_off, len(methods), method_ids_off,
                           len(self.classes), class_defs_off, len(data), data_off)
        assert len(hdr) == HDR
        dex = bytearray(hdr + ids + data)
        dex[12:32] = hashlib.sha1(dex[32:]).digest()
        dex[8:12] = struct.pack('<I', zlib.adler32(bytes(dex[12:])) & 0xffffffff)
        return bytes(dex)

    def code_item(self, m):
        I = self.idx
        # pass 1: addresses
        addr = 0; labels = {}
        for ins in m.code:
            if ins[0] == 'label': labels[ins[1]] = addr; continue
            addr += OPS[ins[0]][1]
        total = addr
        # pass 2: encode
        units = []; addr = 0; outs = 0
        def R(r): return m.reg(r)
        for ins in m.code:
            op = ins[0]
            if op == 'label': continue
            code, size = OPS[op]
            if op == 'return-void':
                u = [code]
            elif op in ('return', 'return-object', 'move-result', 'move-result-object'):
                a = R(ins[1]); assert a < 256; u = [code | a << 8]
            elif op == 'const4':
                a = R(ins[1]); v = ins[2]; assert a < 16 and -8 <= v <= 7; u = [code | ((v & 0xf) << 4 | a) << 8]
            elif op == 'const16':
                a = R(ins[1]); v = ins[2]; assert -32768 <= v <= 32767; u = [code | a << 8, v & 0xffff]
            elif op == 'const':
                a = R(ins[1]); v = ins[2] & 0xffffffff; u = [code | a << 8, v & 0xffff, v >> 16]
            elif op == 'const-string':
                a = R(ins[1]); u = [code | a << 8, I['s'][ins[2]]]
            elif op == 'new-instance':
                a = R(ins[1]); u = [code | a << 8, I['t'][ins[2]]]
            elif op == 'new-array':
                a, b = R(ins[1]), R(ins[2]); assert a < 16 and b < 16; u = [code | (b << 4 | a) << 8, I['t'][ins[3]]]
            elif op in ('iget', 'iget-object', 'iput', 'iput-object'):
                a, b = R(ins[1]), R(ins[2]); assert a < 16 and b < 16; u = [code | (b << 4 | a) << 8, I['f'][ins[3]]]
            elif op in ('if-eqz', 'if-nez', 'if-lez'):
                a = R(ins[1]); off = labels[ins[2]] - addr; u = [code | a << 8, off & 0xffff]
            elif op in ('if-ne', 'if-lt'):
                a, b = R(ins[1]), R(ins[2]); assert a < 16 and b < 16; off = labels[ins[3]] - addr; u = [code | (b << 4 | a) << 8, off & 0xffff]
            elif op == 'aput-object':  # aput-object vAA(value), vBB(array), vCC(index)
                a, b, c = R(ins[1]), R(ins[2]), R(ins[3]); u = [code | a << 8, c << 8 | b]
            elif op == 'add-int/lit8':  # vAA = vBB + #CC
                a, b, lit = R(ins[1]), R(ins[2]), ins[3]; assert -128 <= lit <= 127; u = [code | a << 8, (lit & 0xff) << 8 | b]
            elif op == 'goto':
                off = labels[ins[1]] - addr; u = [code, off & 0xffff]
            elif op.startswith('invoke-'):
                regs = [R(r) for r in ins[1]]; assert len(regs) <= 5 and all(r < 16 for r in regs)
                mref = ins[2]; nargs = len(mref[3]) + (0 if op == 'invoke-static' else 1)
                assert nargs == len(regs), (m.name, mref, regs)
                outs = max(outs, len(regs))
                r = regs + [0] * (5 - len(regs))
                u = [code | (len(regs) << 12 | r[4] << 8), I['m'][(mref[0], mref[1], mref[2], tuple(mref[3]))],
                     r[3] << 12 | r[2] << 8 | r[1] << 4 | r[0]]
            else:
                raise ValueError(op)
            assert len(u) == size, op
            units += u; addr += size
        assert addr == total
        insns = b''.join(struct.pack('<H', x) for x in units)
        out = bytearray(struct.pack('<HHHHII', m.regs, m.ins, outs, len(m.tries), 0, len(units)))
        out += insns
        if m.tries:
            if len(units) % 2: out += b'\0\0'
            handlers = sorted({h for (_, _, h) in m.tries}, key=lambda h: labels[h])
            hl = bytearray(uleb(len(handlers))); hoff = {}
            for h in handlers:
                hoff[h] = len(hl); hl += b'\x00' + uleb(labels[h])  # sleb128(0) = 0x00, then catch_all_addr
            for (s, e, h) in sorted(m.tries, key=lambda t: labels[t[0]]):
                st, en = labels[s], labels[e]; assert en > st
                out += struct.pack('<IHH', st, en - st, hoff[h])
            out += hl
        return bytes(out)
