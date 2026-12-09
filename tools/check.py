# Underseal format checker, Python 3.8+, stdlib only (PROTOCOL.md section 16, "Checks"). The same checks, in the same
# order and with the same codes, as `underseal check`:
#   python3 check.py server-key.bin plan.json    a server key file against its plan (the GET /api/plan answer)
#   python3 check.py request.bin [plan.json]     a POST /api/decisions body; without plan.json, only the plan-free checks
#   python3 check.py --list                      the checks as JSON
#   python3 check.py --tls [port]                your client's TLS hello (PROTOCOL.md section 1): listens on
#                                                localhost:port (default 9443); point your client at
#                                                https://localhost:<port>/ once. Prints its JA3 string and MD5 and
#                                                whether it offers SecP384r1MLKEM1024 (4589) or X25519MLKEM768
#                                                (4588) over TLS 1.3, the key exchanges the API accepts
# Exit 0: passed. Exit 1: "<code>: <message> (<detail>)", the first check that failed. Exit 2: usage or unknown preset.
import functools, json, math, struct, sys
PRESETS = {  # name: (log N, Q primes, dnum, Q then P primes[, key gadget logQP])
    "h16-g20-a31-l22": (16, 23, 6, [2147352577, 2146959361, 2146041857, 2144468993, 2142502913, 2135818241, 2135162881, 2135031809, 2134638593, 2132279297, 2130706433, 2130444289, 2128740353, 2126118913, 2125725697, 2121793537, 2120482817, 2119303169, 2117468161, 2114977793, 2114191361, 2113929217, 2113011713, 2112225281, 2109603841, 2108817409, 2107506689, 2107113473, 2106458113, 2102788097, 2102132737, 2100953089, 2099249153, 2098593793, 2096889857, 2095710209, 2095054849, 2094661633, 2094530561], 888)}
CHECKS = {
    "key_size": "the server key is not the plan's size (GET /api/plan key_bytes)",
    "key_header": "the server key does not start with the plan's u32 LE header length and a JSON frames header {v, meta, arrays}",
    "key_version": "the frames version is not 1",
    "key_preset": "the key's preset is not the plan's",
    "key_id": "key_id is not 16 lowercase hex characters",
    "key_steps": "the keys are not the plan's (rot_levels steps and relin, in the plan's order)",
    "key_layout": "a key's galois, top, rows, digits or n_digits, or the response key's n_digits, is not the plan's",
    "key_seed": "a seed is not 64 lowercase hex characters",
    "key_arrays": "the arrays are not one |u1 array per digit of its rows' packed size (prime bit widths x N / 8)",
    "key_spelling": "the header is not spelled as Python's json.dumps writes it (', ' and ': ' separators, field order, ASCII escapes)",
    "key_residue": "a packed value is not below its prime",
    "key_set": "the key set is not the plan's (GET /api/plan key_set)",
    "key_upload": "the uploaded key does not match its declared size and CRC32C; upload again",
    "req_shape": "the body is not [u32 LE length][sealed question][u32 LE length][frames header][ciphertexts]",
    "req_question": "the sealed question is not 1682 bytes to 1 MiB, or does not open to {model?, questions}",
    "req_questions": "questions is not 1 to max_questions named questions, or their tokens total over max_schema_question_tokens",
    "req_qname": "a question name is not 1 to 64 characters of A-Z a-z 0-9 _ -",
    "req_qtype": "a question type is not choice, score or noul",
    "req_criteria": "criteria is not 2 to max_options options (choice), 2 to 10 levels (score), or absent or {true, false} texts (noul), or instructions is empty",
    "req_model": "model is not ellie or ellie-<version>",
    "req_header": "the frames header is not one JSON object {v, meta: {k, layout, scans, subset_k, cts}, arrays} with no other fields",
    "req_version": "the frames version is not 1",
    "req_layout": "the layout is not the plan's (GET /api/plan layout)",
    "req_windows": "k is not a ciphertext count of 1 or more (even on hb-digit-v1: 2 ciphertexts a window)",
    "req_subset": "subset_k is not 6 on an hb-trace-v1 request, or is given on another layout",
    "req_scans": "scans is not 2 to 64 ciphertext counts of 1 or more (even on hb-digit-v1) summing to k",
    "req_cts": "the ciphertexts are not ceil(k / windows_per_ct), one array each",
    "req_level": "a ciphertext's level is not the plan's in_level",
    "req_scale": "a ciphertext's scale is not the plan's in_scale",
    "req_seed": "a ciphertext's seed is not 64 lowercase hex characters",
    "req_array": "a ciphertext array is not |u1 of the plan's ct_bytes",
    "req_length": "the body length is not its header's size plus its ciphertexts (Content-Length)",
    "req_residue": "a ciphertext value is not below its prime"}
def gadgets(L2, NQ, NP, KG):
    """Per key top t: (digits as Q pid runs, special primes n): the fewest digits of Q_t (runs minimising the largest bit
    sum, ties smaller first) whose shortest special prefix clears the largest digit by 12 bits within KG bits."""
    def runs(b, parts):
        n, pre = len(b), [0.0]
        for x in b:
            pre.append(pre[-1] + x)
        @functools.lru_cache(maxsize=None)
        def best(i, k):
            if k == 1:
                return (round(pre[n] - pre[i], 9), (round(pre[n] - pre[i], 9),), (n,))
            out = None
            for j in range(i + 1, n - k + 2):
                m, sums, cuts = best(j, k - 1); v = round(pre[j] - pre[i], 9)
                c = (max(v, m), (v,) + sums, (j,) + cuts)
                if out is None or c[:2] < out[:2]:
                    out = c
            return out
        cuts = (0,) + best(0, parts)[2]
        return [list(range(cuts[i], cuts[i + 1])) for i in range(parts)]
    out = []
    for t in range(NQ):
        bq = sum(L2[:t + 1])
        for d in range(1, t + 2):
            digs = runs(L2[:t + 1], d); need = max(sum(L2[j] for j in g) for g in digs) + 12
            n = next((n for n in range(1, NP + 1) if sum(L2[NQ:NQ + n]) >= need), None)
            if n is not None and bq + sum(L2[NQ:NQ + n]) <= KG + 1e-9:
                out.append((digs, n)); break
    return out
DIGIT = "hb-digit-v1"  # 2 ciphertexts a window (A = nibble >> 2, B = nibble & 3): k and every scan even
TRACE_K = 6  # hb-trace-v1 subset requests (c0 coefficients j = 0 mod 2^6)
class Failed(Exception):
    pass
def need(ok, code, detail=""):
    if not ok:
        raise Failed(f"{code}: {CHECKS[code]}" + (f" ({detail})" if detail else ""))
def hexn(x, n): return isinstance(x, str) and len(x) == n and all(c in "0123456789abcdef" for c in x)
def isint(x): return isinstance(x, int) and not isinstance(x, bool)
class Preset:
    def __init__(self, name):
        if name not in PRESETS:
            sys.exit(f"check.py: preset {name!r} is not one this checker knows ({', '.join(PRESETS)}): get a newer check.py")
        logn, self.nq, dnum, self.q, *kg = PRESETS[name]
        self.n, self.np, a, self.l2 = 1 << logn, len(self.q) - self.nq, -(-self.nq // dnum), [math.log2(q) for q in self.q]
        self.kd = [list(range(s, min(s + a, self.nq))) for s in range(0, self.nq, a)]
        self.cap = max(sum(self.l2[j] for j in d) for d in self.kd)
        self.gad = gadgets(self.l2, self.nq, self.np, kg[0]) if kg else None  # per-key gadget: each top its digits, specials
    def bits(self, pids): return [self.q[j].bit_length() for j in pids]
    def size(self, pids, n=None): return sum(b * (n or self.n) // 8 for b in self.bits(pids))
    def split(self, l):  # the digits at level l, merged while under the largest full digit (PROTOCOL.md section 4)
        out = []
        for i, b in enumerate(self.kd):
            d = [j for j in b if j <= l]
            if d and out and sum(self.l2[j] for j in out[-1][1] + d) <= self.cap + 1e-9:
                out[-1] = (out[-1][0] + [i], out[-1][1] + d)
            elif d:
                out.append(([i], d))
        return out
    def nsp(self, top, i):  # special primes key digit i uses in a key cut to top (0: a dead digit)
        need_ = [sum(self.l2[j] for j in d) for l in range(top + 1) for ids, d in self.split(l) if i in ids]
        have = 0.0
        for n in range(self.np):
            have += self.l2[self.nq + n]
            if need_ and have >= max(need_) + 12:
                return n + 1
        return self.np if need_ else 0
    def key_layout(self, plan):  # the plan's key: expected key metas (seeds left out), array pid lists, response digits
        tops, metas, parts = {int(k): v for k, v in plan["rot_levels"].items()}, {}, {}
        for name, top, g in [(str(s), t, pow(5, s % (self.n // 2), 2 * self.n)) for s, t in tops.items()] + [("relin", plan["relin_top"], None)]:
            if self.gad:  # every digit live, each over all rows 0..top and the key's own special prefix
                digs, ni = self.gad[top]; pos = list(range(top + 1)) + list(range(self.nq, self.nq + ni))
                metas[name] = {"step": int(name) if g else "relin", "galois": g, "top": top, "rows": pos, "digits": list(range(len(digs))), "n_digits": len(digs)}
                parts[name] = [pos] * len(digs)
                continue
            sp = [self.nsp(top, i) for i in range(len(self.kd))]
            pos = list(range(top + 1)) + list(range(self.nq, self.nq + max(sp)))
            metas[name] = {"step": int(name) if g else "relin", "galois": g, "top": top, "rows": pos, "digits": [i for i in range(len(self.kd)) if sp[i]], "n_digits": len(self.kd)}
            parts[name] = [pos[:top + 1 + n] for n in sp if n]
        order = plan.get("order") or []
        names = [n for i, n in enumerate(order) if n in parts and n not in order[:i]]
        names = (["relin"] if "relin" not in names else []) + names + [str(t) for t in sorted(tops) if str(t) not in names]
        nout = sum(-(-self.q[j].bit_length() // 16) for j in (0, 1))
        return names, [metas[n] for n in names], [p for n in names for p in parts[n]] + [[0, 1, self.nq]] * nout, nout
    def residues(self, buf, off, pids, code, n=None):  # every value of the rows at buf[off:] below its prime (8 values a w-byte chunk)
        for row, j in enumerate(pids):
            q, w = self.q[j], self.q[j].bit_length()
            mask, end = (1 << w) - 1, off + w * (n or self.n) // 8
            for c in range(off, end, w):
                x = int.from_bytes(buf[c:c + w], "little")
                for k in range(8):
                    need((x >> (w * k)) & mask < q, code, f"row {row} (prime {q}), value {(c - off) // w * 8 + k}")
            off = end
        return off
def check_key(buf, plan):
    p = Preset(plan["preset"])
    names, metas, arrays, nout = p.key_layout(plan)
    sizes = [p.size(a) for a in arrays]
    head = lambda kid, seeds, oseed: json.dumps({"v": 1, "meta": {"preset": plan["preset"], "key_id": kid, "keys": [{"step": m["step"], "galois": m["galois"], "seed": s, **{f: m[f] for f in ("top", "rows", "digits", "n_digits")}} for m, s in zip(metas, seeds)], "out": {"seed": oseed, "n_digits": nout}}, "arrays": [{"dtype": "|u1", "shape": [s]} for s in sizes]}).encode()
    total = 4 + len(head("0" * 16, ["0" * 64] * len(metas), "0" * 64)) + sum(sizes)
    if plan.get("key_bytes") not in (None, total):
        sys.exit(f"check.py: this checker's {plan['preset']} key is {total} bytes, the plan's is {plan['key_bytes']}: get a newer check.py")
    need(len(buf) == total, "key_size", f"{len(buf)} bytes, the plan's key is {total}")
    hl, want = struct.unpack("<I", buf[:4])[0], total - 4 - sum(sizes)
    need(hl == want, "key_header", f"header length {hl}, the plan's is {want}")
    try:
        h = json.loads(buf[4:4 + hl].decode())
        m, ks = h["meta"], h["meta"]["keys"]
        ok = isinstance(ks, list) and isinstance(m["out"], dict) and isinstance(h["arrays"], list) and all(isinstance(k, dict) for k in ks)
        [(k["step"], k["galois"], k["seed"], k["top"], k["rows"], k["digits"], k["n_digits"]) for k in ks] + [m["preset"], m["key_id"], m["out"]["seed"], m["out"]["n_digits"], h["v"]]
    except (ValueError, KeyError, TypeError, IndexError):
        ok = False
    need(ok, "key_header")
    need(h["v"] == 1, "key_version", f"v {h['v']}")
    need(m["preset"] == plan["preset"], "key_preset", f"{m['preset']!r}, the plan's is {plan['preset']!r}")
    need(hexn(m["key_id"], 16), "key_id", repr(m["key_id"]))
    need([str(k["step"]) for k in ks] == names, "key_steps", f"{[str(k['step']) for k in ks]}, the plan's are {names}")
    for k, e in zip(ks, metas):
        need(all(k[f] == e[f] for f in ("galois", "top", "rows", "digits", "n_digits")), "key_layout", f"key {k['step']}")
    need(m["out"]["n_digits"] == nout, "key_layout", "the response key")
    for s in [k["seed"] for k in ks] + [m["out"]["seed"]]:
        need(hexn(s, 64), "key_seed", repr(s))
    need(h["arrays"] == [{"dtype": "|u1", "shape": [s]} for s in sizes], "key_arrays", f"{len(h['arrays'])} arrays, the plan's are {len(sizes)}")
    need(buf[4:4 + hl] == head(m["key_id"], [k["seed"] for k in ks], m["out"]["seed"]), "key_spelling")
    off = 4 + hl
    for a in arrays:
        off = p.residues(buf, off, a, "key_residue")
def check_request(buf, plan):
    need(len(buf) >= 4, "req_shape")
    ql = struct.unpack("<I", buf[:4])[0]
    need(1682 <= ql <= 1 << 20, "req_question", f"{ql} bytes")
    need(len(buf) >= 8 + ql, "req_shape")
    hl, off = struct.unpack("<I", buf[4 + ql:8 + ql])[0], 8 + ql
    need(len(buf) >= off + hl, "req_shape")
    try:  # read strictly: known fields only, absent ones zero
        h = json.loads(buf[off:off + hl].decode())
        m, cts, arrs = h.get("meta", {}), h.get("meta", {}).get("cts") or [], h.get("arrays") or []
        ok = set(h) <= {"v", "meta", "arrays"} and set(m) <= {"k", "layout", "scans", "subset_k", "cts"} and isint(h.get("v", 0)) and isint(m.get("k", 0)) \
            and (m.get("subset_k") is None or isint(m["subset_k"])) \
            and isinstance(m.get("layout", ""), str) and (m.get("scans") is None or isinstance(m["scans"], list) and all(map(isint, m["scans"]))) \
            and all(isinstance(c, dict) and set(c) <= {"seed", "level", "scale"} and isinstance(c.get("seed", ""), str) and isint(c.get("level", 0))
                    and isinstance(c.get("scale", 0), (int, float)) and not isinstance(c.get("scale"), bool) for c in cts) \
            and all(isinstance(a, dict) and set(a) <= {"dtype", "shape"} and isinstance(a.get("dtype", ""), str) and all(map(isint, a.get("shape") or [])) for a in arrs)
    except (ValueError, AttributeError, TypeError):
        ok = False
    need(ok, "req_header")
    off += hl
    k, scans = m.get("k", 0), m.get("scans")
    need(h.get("v", 0) == 1, "req_version", f"v {h.get('v', 0)}")
    need(m.get("layout", "") == (plan or {}).get("layout", DIGIT), "req_layout", repr(m.get("layout", "")))
    digit = m.get("layout") == DIGIT
    need(k >= 1 and not (digit and k % 2), "req_windows", f"k {k}" + (" (hb-digit-v1: 2 ciphertexts a window)" if digit else ""))
    need(("subset_k" in m) == (m.get("layout") == "hb-trace-v1") and m.get("subset_k", TRACE_K) == TRACE_K, "req_subset",
         f"layout {m.get('layout', '')}, subset_k {m.get('subset_k', 'absent')}")
    need(scans is None or 2 <= len(scans) <= 64 and min(scans) >= 1 and sum(scans) == k and not (digit and any(s % 2 for s in scans)),
         "req_scans", f"{scans}, k {k}")
    if plan is None:
        need(len(cts) == len(arrs) >= 1, "req_cts")
        for c, a in zip(cts, arrs):
            need(hexn(c.get("seed", ""), 64), "req_seed")
            need(a.get("dtype", "") == "|u1" and len(a.get("shape") or []) == 1, "req_array")
        need(len(buf) == off + sum(a["shape"][0] for a in arrs), "req_length", f"{len(buf)} bytes")
        return "plan-free checks only: pass plan.json for the ciphertext count, level, scale, sizes and values"
    p, lv = Preset(plan["preset"]), plan["in_level"]
    wpc, ctb = 1, p.size(range(lv + 1), p.n >> TRACE_K)  # hb-trace-v1: one window a ciphertext, N / 2^6 values a row
    if (plan.get("windows_per_ct", wpc), plan.get("ct_bytes", ctb)) != (wpc, ctb):
        sys.exit(f"check.py: this checker's {plan['preset']} ciphertext is {ctb} bytes for {wpc} windows, the plan's {plan.get('ct_bytes')} for {plan.get('windows_per_ct')}: get a newer check.py")
    n = -(-k // wpc)
    need(len(cts) == len(arrs) == n, "req_cts", f"{len(cts)} ciphertexts, {len(arrs)} arrays; k {k} windows are {n}")
    for i, (c, a) in enumerate(zip(cts, arrs)):
        need(c.get("level", 0) == lv, "req_level", f"ciphertext {i}: {c.get('level', 0)}, the plan's is {lv}")
        need(c.get("scale", 0) == plan["in_scale"], "req_scale", f"ciphertext {i}: {c.get('scale', 0)}, the plan's is {plan['in_scale']}")
        need(hexn(c.get("seed", ""), 64), "req_seed", f"ciphertext {i}")
        need(a.get("dtype", "") == "|u1" and a.get("shape") == [ctb], "req_array", f"ciphertext {i}: {a}, the plan's is [{ctb}]")
    need(len(buf) == off + n * ctb, "req_length", f"{len(buf)} bytes, k {k} windows are {off + n * ctb}")
    for _ in range(n):
        off = p.residues(buf, off, list(range(lv + 1)), "req_residue", p.n >> TRACE_K)
def ja3(rec):
    """The JA3 string of one TLS record holding a ClientHello (GREASE dropped, as JA3 does)."""
    grease = lambda v: v & 0x0f0f == 0x0a0a and v >> 8 == v & 0xff
    u16 = lambda b, o: struct.unpack_from(">H", b, o)[0]
    if len(rec) < 43 or rec[0] != 22 or rec[5] != 1:
        raise ValueError("not a TLS ClientHello (is the client using https://?)")
    p, ver = 9, u16(rec, 9)
    p += 2 + 32
    p += 1 + rec[p]
    n = u16(rec, p)
    cs = [u16(rec, p + 2 + i) for i in range(0, n, 2)]
    p += 2 + n
    p += 1 + rec[p]
    end = p + 2 + u16(rec, p)
    p += 2
    ex, gr, pf = [], [], []
    while p + 4 <= end:
        t, l = u16(rec, p), u16(rec, p + 2)
        d = rec[p + 4:p + 4 + l]
        ex.append(t)
        if t == 10:
            gr = [u16(d, 2 + i) for i in range(0, u16(d, 0), 2)]
        if t == 11:
            pf = list(d[1:1 + d[0]])
        p += 4 + l
    f = lambda xs: "-".join(str(x) for x in xs if not grease(x))
    return f"{ver},{f(cs)},{f(ex)},{f(gr)},{'-'.join(map(str, pf))}"


def tls(port=9443):
    """Print the JA3 of the first hello that reaches localhost:port; exit 0 when it offers SecP384r1MLKEM1024 (4589)
    or X25519MLKEM768 (4588) over TLS 1.3, the post-quantum hybrids the API accepts."""
    import hashlib, socket
    srv = socket.create_server(("127.0.0.1", port))
    print(f"listening on localhost:{port}: point your client at https://localhost:{port}/ (it will fail after the hello)",
          file=sys.stderr, flush=True)
    c, _ = srv.accept()
    c.settimeout(10)
    buf = b""
    while len(buf) < 5 or len(buf) < 5 + struct.unpack_from(">H", buf, 3)[0]:
        b = c.recv(65536)
        if not b:
            break
        buf += b
    c.close(); srv.close()
    s = ja3(buf)
    h = hashlib.md5(s.encode()).hexdigest()
    f = s.split(",")
    names = {"4589": "SecP384r1MLKEM1024", "4588": "X25519MLKEM768"}
    pq = [names[g] for g in f[3].split("-") if g in names]
    ok = bool(pq) and all(e in f[2].split("-") for e in ("43", "51"))
    print(f"ja3 {h}\nhello {s}\noffers "
          f"{', '.join(pq) if ok else 'no post-quantum hybrid: the API needs SecP384r1MLKEM1024 (4589) or X25519MLKEM768 (4588) over TLS 1.3'}")
    sys.exit(0 if ok else 1)


def main(argv):
    if argv[1:2] == ["--tls"]:
        return tls(int(argv[2]) if len(argv) > 2 else 9443)
    if argv[1:] == ["--list"]:
        return print(json.dumps([{"code": c, "message": m} for c, m in CHECKS.items()], indent=1))
    if len(argv) not in (2, 3):
        sys.exit(__doc__ or "usage: python3 check.py server-key.bin plan.json | request.bin [plan.json] | --list | --tls [port]")
    buf, plan = open(argv[1], "rb").read(), json.load(open(argv[2])) if len(argv) == 3 else None
    key = b'"keys": [' in buf[:1 << 21] and b'"cts": [' not in buf[:1 << 21]
    if key and plan is None:
        sys.exit("check.py: a server key is checked against its plan: python3 check.py server-key.bin plan.json")
    try:
        note = check_key(buf, plan) if key else check_request(buf, plan)
    except Failed as e:
        print(e)
        sys.exit(1)
    print(f"ok: {'server key' if key else 'request'}, {len(buf)} bytes" + (f"; {note}" if note else ""))


if __name__ == "__main__":
    main(sys.argv)
