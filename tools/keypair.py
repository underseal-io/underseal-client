# Underseal key pair in plain Python 3.8+, stdlib only (PROTOCOL.md, "Make a key pair without our client"): python3 keypair.py plan.json
# The work is ~1,200 rows of N = 65,536 numbers (an error's NTT, a ChaCha20 stream, a multiply-add, per key digit and
# prime). It runs on every core; one NTT modulo a product of 4 primes does all 4 (CRT); ChaCha20 runs every block of a
# stream at once in big-int lanes. About a minute on a laptop.
import array, base64, bisect, functools, hashlib, json, math, multiprocessing, os, struct, sys
PRESETS = {"h16-g20-a31-l22": (16, 23, 6, [2147352577, 2146959361, 2146041857, 2144468993, 2142502913, 2135818241, 2135162881, 2135031809, 2134638593, 2132279297, 2130706433, 2130444289, 2128740353, 2126118913, 2125725697, 2121793537, 2120482817, 2119303169, 2117468161, 2114977793, 2114191361, 2113929217, 2113011713, 2112225281, 2109603841, 2108817409, 2107506689, 2107113473, 2106458113, 2102788097, 2102132737, 2100953089, 2099249153, 2098593793, 2096889857, 2095710209, 2095054849, 2094661633, 2094530561], 888)}
CDT = [7574704767, 58436459010, 368182232654, 2079016234548, 10649370734909, 49587773140467, 210040056274840, 809695945074272, 2842271668495539, 9090829517988392, 26512960926444384, 70569583930334816, 171613356834315808, 381795750084412992, 778321633246508288, 1456798709674487808, 2509699001516235264, 3991629181970038272, 5883348370280454144, 8073499201280403456, 10373244872429148160, 12563395703429097472, 14455114891739512832, 15937045072193314816, 16989945364035061760, 17668422440463040512, 18064948323625136128, 18275130716875233280, 18376174489779214336, 18420231112783104000, 18437653244191559680, 18443901802041053184, 18445934377764474880, 18446534033653274624, 18446694485936408576, 18446733424338814976, 18446741994693314560, 18446743705527316480, 18446744015273091072, 18446744066134845440]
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
def setup(preset):
    """The preset's ring and primes as module globals (the main process and every pool worker run this)."""
    global N, NQ, Q, KD, CAP, BRV
    logn, NQ, dnum, Q, kg = PRESETS[preset]
    N, a, L2 = 1 << logn, -(-NQ // dnum), [math.log2(q) for q in Q]
    KD = [list(range(s, min(s + a, NQ))) for s in range(0, NQ, a)]
    CAP = max(sum(L2[j] for j in d) for d in KD)
    BRV = [int(format(k, f"0{logn}b")[::-1], 2) for k in range(N)]
    return L2, kg
def split(l, L2):
    out = []
    for i, b in enumerate(KD):
        d = [j for j in b if j <= l]
        if d and out and sum(L2[j] for j in out[-1][1] + d) <= CAP + 1e-9:
            out[-1] = (out[-1][0] + [i], out[-1][1] + d)
        elif d:
            out.append(([i], d))
    return out
def nsp(top, i, L2):
    need = [sum(L2[j] for j in d) for l in range(top + 1) for ids, d in split(l, L2) if i in ids]
    have = 0.0
    for n in range(len(Q) - NQ):
        have += L2[NQ + n]
        if need and have >= max(need) + 12:
            return n + 1
    return len(Q) - NQ if need else 0
G = 4   # primes per NTT pass
def group(g): return range(G * g, min(G * g + G, len(Q)))
@functools.lru_cache(maxsize=None)
def roots(g):
    """NTT modulus and twiddles for prime group g. By CRT, one NTT modulo the product P of the group's primes is the NTT
    modulo each of them: the root R is each prime's own primitive 2N-th root (smallest non-residue generator) mod that prime."""
    P, R = math.prod(Q[j] for j in group(g)), 0
    for j in group(g):
        q, x = Q[j], 2
        while pow(x, (q - 1) // 2, q) == 1 or pow(pow(x, (q - 1) // (2 * N), q), N, q) != q - 1:
            x += 1
        M = P // q
        R += pow(x, (q - 1) // (2 * N), q) * M * pow(M, -1, q)
    pw = [1] * N
    for k in range(1, N):
        pw[k] = pw[k - 1] * R % P
    return P, [pw[b] for b in BRV]
def ntt(c, g):
    """Negacyclic NTT (bit-reversed order) of the integer polynomial c modulo the product P of prime group g's primes,
    left unreduced: value % Q[j] is the NTT modulo prime j of the group."""
    P, w = roots(g)
    a, m, h = list(c), 1, N // 2
    while m < N:   # Cooley-Tukey; only products are reduced mod P, sums stay below 17 P
        if h >= m:   # long blocks: block i's halves, one twiddle w[m + i]
            for i in range(m):
                z, s = w[m + i], 2 * i * h
                u, v = a[s:s + h], [x * z % P for x in a[s + h:s + 2 * h]]
                a[s:s + h], a[s + h:s + 2 * h] = [x + y for x, y in zip(u, v)], [x - y for x, y in zip(u, v)]
        else:   # short blocks: offset t of every block at once, block i's twiddle w[m + i]
            W = w[m:2 * m]
            for t in range(h):
                u, v = a[t::2 * h], [x * z % P for x, z in zip(a[t + h::2 * h], W)]
                a[t::2 * h], a[t + h::2 * h] = [x + y for x, y in zip(u, v)], [x - y for x, y in zip(u, v)]
        m, h = 2 * m, h // 2
    return a
M32 = (1 << 32) - 1
def chacha(seed, n0, n1, n2, nb):
    """ChaCha20 keystream bytes of blocks 0..nb-1 (key seed, nonce n0 n1 n2), every block at once: each state word is one
    big int with that word of block c in 40-bit lane c. Sums are not masked (a lane's high bits only gather carries,
    < 2^39 by the end); each rotation keeps 32 bits, so every word is clean after its next rotation and at the output."""
    def lanes(words):
        b = bytearray(5 * nb)
        for k in range(4):
            b[k::5] = words[k::4]
        return int.from_bytes(b, "little")
    ones = lanes(struct.pack("<I", 1) * nb)
    x = [c * ones for c in (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574, *struct.unpack("<8I", seed))]
    x += [lanes(struct.pack(f"<{nb}I", *range(nb))), n0 * ones, n1 * ones, n2 * ones]
    s, rot = list(x), {k: (ones * ((1 << 32 - k) - 1), 32 - k, ones * ((1 << k) - 1)) for k in (16, 12, 8, 7)}
    for _ in range(10):
        for a, b, c, d in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15), (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
            for p, q, r, k in ((a, b, d, 16), (c, d, b, 12), (a, b, d, 8), (c, d, b, 7)):   # p += q; r = (r ^ p) <<< k
                lo, sh, hi = rot[k]
                x[p] += x[q]
                t = x[r] ^ x[p]
                x[r] = (t & lo) << k | t >> sh & hi
    out = bytearray(64 * nb)
    for i in range(16):
        w = ((x[i] + s[i]) & ones * M32).to_bytes(5 * nb, "little")
        for k in range(4):
            out[4 * i + k::64] = w[k::5]
    return bytes(out)
def uniform(seed, sub, j):
    """N values congruent mod Q[j] to the stream's 128-bit little-endian words (lo + hi 2^64), left unreduced."""
    v, c = struct.unpack(f"<{2 * N}Q", chacha(seed, 2, j, sub, N // 4)), (1 << 64) % Q[j]
    return [lo + hi * c for lo, hi in zip(v[0::2], v[1::2])]
def u64(seed, dom, n): return struct.unpack(f"<{n}Q", chacha(seed, dom, 0, 0, n // 8))
class Rand:
    def __init__(self, master): self.m, self.n = master, 0
    def fresh(self, label):
        self.n += 1
        return hashlib.blake2b(label.encode() + struct.pack("<Q", self.n), key=self.m, digest_size=32, person=b"underseal.v1").digest()
    def ternary(self, n): return [v % 3 - 1 for v in u64(self.fresh("secret"), 3, n)]
def error(seed): return [bisect.bisect_right(CDT, v) - 20 for v in u64(seed, 4, N)]
def pack(v, w):
    n = len(v) * w // 8
    while len(v) > 1:
        v, w = [a | b << w for a, b in zip(v[::2], v[1::2])], 2 * w
    return v[0].to_bytes(n, "little")
WORKER = {}
def worker(preset, S=None):
    setup(preset)
    WORKER["S"] = S
def secret(job):
    """Secret c's NTT modulo each prime of group g, one array per prime."""
    name, c, g = job
    a = ntt(c, g)
    return [((name, j), array.array("L", [x % Q[j] for x in a])) for j in group(g)]
@functools.lru_cache(maxsize=None)
def galois(step):
    g = pow(5, step % (N // 2), 2 * N)
    return [BRV[((2 * BRV[k] + 1) * g % (2 * N) - 1) // 2] for k in range(N)]
def digit(task):
    """Primes js (one prime group) of a key digit, bit-packed per prime j: NTT(e) - a s + g f mod Q[j], with e from eseed,
    a = uniform(aseed, i, j), g = gad[j] (0 off the digit) and f the key's source: s rotated by its Galois step, s^2
    (relin) or s (output key)."""
    eseed, aseed, i, js, gad, src = task
    E, S, out = ntt(error(eseed), js[0] // G), WORKER["S"], []
    for j in js:
        q, g = Q[j], gad.get(j, 0)
        a, s = uniform(aseed, i, j), S["sout" if src == "out" else "s", j]
        if g:
            f = S["s", j]
            f = f if src == "out" else [x * x % q for x in f] if src == "relin" else [f[p] for p in galois(src)]
            b = [(x - y * z + g * u) % q for x, y, z, u in zip(E, a, s, f)]
        else:
            b = [(x - y * z) % q for x, y, z in zip(E, a, s)]
        out.append(pack(b, q.bit_length()))
    return b"".join(out)
def switching_key(r, src, top, L2, gad):
    """A key's metadata and its digit tasks, drawing from r in the reference order (seed, then one error per digit)."""
    seed, rows = r.fresh("key_a"), list(range(top + 1))
    if gad:
        digs, ni = gad[top]
        pos, g = rows + list(range(NQ, NQ + ni)), math.prod(Q[NQ:NQ + ni])
        tasks = [(r.fresh("error"), seed, i, pos, {j: g % Q[j] for j in d}, src) for i, d in enumerate(digs)]
        return {"seed": seed.hex(), "top": top, "rows": pos, "digits": list(range(len(digs))), "n_digits": len(digs)}, tasks
    sp, tasks = [nsp(top, i, L2) for i in range(len(KD))], []
    pos = rows + list(range(NQ, NQ + max(sp)))
    for i, ni in enumerate(sp):
        if not ni:
            r.n += 1
            continue
        g = math.prod(Q[NQ:NQ + ni])
        tasks.append((r.fresh("error"), seed, i, pos[:top + 1 + ni], {j: g % Q[j] for j in KD[i] if j <= top}, src))
    return {"seed": seed.hex(), "top": top, "rows": pos, "digits": [i for i in range(len(KD)) if sp[i]], "n_digits": len(KD)}, tasks
def frames(meta, arrs):
    """The key file's pieces: header length, JSON header, then the arrays."""
    head = json.dumps({"v": 1, "meta": meta, "arrays": [{"dtype": "|u1", "shape": [len(a)]} for a in arrs]}).encode()
    return [struct.pack("<I", len(head)) + head] + arrs
def main(path):
    plan = json.load(open(path))
    L2, kg = setup(plan["preset"])
    gad = gadgets(L2, NQ, len(Q) - NQ, kg) if kg else None   # per-key gadget presets: each key its own digits and special prefix
    master = os.urandom(32)
    r = Rand(master)
    s = r.ternary(N)
    om = hashlib.blake2b(b"out", key=master, digest_size=32, person=b"underseal.v1").digest()
    sout = [0] * N
    for i, v in enumerate(Rand(om).ternary(8192)):
        sout[N // 8192 * i] = v
    key_id = hashlib.sha256(r.fresh("key_id")).hexdigest()[:16]
    tops, parts = {int(k): v for k, v in plan["rot_levels"].items()}, {}
    for step in sorted(tops):
        meta, tasks = switching_key(r, step, tops[step], L2, gad)
        parts[str(step)] = ({"step": step, "galois": pow(5, step % (N // 2), 2 * N), **meta}, tasks)
    meta, tasks = switching_key(r, "relin", plan["relin_top"], L2, gad)
    parts["relin"] = ({"step": "relin", "galois": None, **meta}, tasks)
    o, E, otasks = Rand(om), [0, 1, NQ], []   # output key: digits of 16 bits of rows 0 and 1, special prime NQ
    o.n = 1
    oseed = o.fresh("key_a")
    for j in (0, 1):
        for k in range(-(-Q[j].bit_length() // 16)):
            otasks.append((o.fresh("error"), oseed, len(otasks), E, {j: Q[NQ] * 2 ** (16 * k) % Q[j]}, "out"))
    names = [n for i, n in enumerate(plan["order"]) if n in parts and n not in plan["order"][:i]]
    names = (["relin"] if "relin" not in names else []) + names + [str(t) for t in sorted(tops) if str(t) not in names]
    tasks = [t for n in names for t in parts[n][1]] + otasks
    jobs = [("s", s, g) for g in range(-(-len(Q) // G))] + [("sout", sout, g) for g in sorted({j // G for j in E})]
    with multiprocessing.Pool(os.cpu_count(), worker, (plan["preset"],)) as pool:   # the secrets' NTTs, on every core
        S = dict(kv for got in pool.map(secret, jobs, chunksize=1) for kv in got)
    # each digit runs as one task per prime group (one NTT of its error each); the pieces join back in prime order
    pieces = [[(*t[:3], [j for j in t[3] if j // G == g], *t[4:]) for g in sorted({j // G for j in t[3]})] for t in tasks]
    with multiprocessing.Pool(os.cpu_count(), worker, (plan["preset"], S)) as pool:   # each digit's prime groups, on every core
        got = pool.imap(digit, [p for ps in pieces for p in ps])
        arrs = [b"".join(next(got) for _ in ps) for ps in pieces]
    out, oarrs = {"seed": oseed.hex(), "n_digits": len(otasks)}, arrs[-len(otasks):]
    key = frames({"preset": plan["preset"], "key_id": key_id, "keys": [parts[n][0] for n in names], "out": out}, arrs)
    fp = base64.b64encode(hashlib.sha256(b"".join(frames({"preset": plan["preset"], "out": out}, oarrs))).digest()).decode().rstrip("=")
    with os.fdopen(os.open("underseal-secret.key", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        f.write(base64.b64encode(master).decode())
    with open("underseal-server-key.bin", "wb") as f:
        f.writelines(key)
    print(f"Wrote underseal-server-key.bin ({sum(map(len, key))} bytes, key us1:SHA256:{fp}): upload it on the Keys page.")
    print("Your secret key is in underseal-secret.key: it stays on this machine; never upload or share it.")
if __name__ == "__main__":
    main(sys.argv[1])
