namespace modular;
import std;
// Little-endian base-2^32 limbs. Zero-BCE CIOS Montgomery arithmetic.
struct Num { w: u64[128] = [0; 128] }
struct Field { n: i64, modulus: Num, inv: u64, one: Num }
let MASK: u64 = 0xffffffff;

inline fn load(s: const u8[:]) -> Num {
    var a = Num { .. };
    let len = s.len;
    for i in len {
        let idx = (i >> 2) & 127;
        a.w[idx] |= (s[len - 1 - i] as u64) << ((i & 3) << 3);
    }
    return a;
}

inline fn store(a: const Num&, dst: u8[:]) {
    let len = dst.len;
    for i in len {
        let idx = (i >> 2) & 127;
        dst[len - 1 - i] = ((a.w[idx] >> ((i & 3) << 3)) & 255) as! u8;
    }
}

inline fn small(v: u64) -> Num { var a = Num { .. }; a.w[0] = v; return a; }

inline fn cmp(a: const Num&, b: const Num&, n: i64) -> i64 {
    var j = n;
    while j > 0 {
        j -= 1;
        let idx = j & 127;
        if a.w[idx] != b.w[idx] { return if a.w[idx] < b.w[idx] { -1 } else { 1 }; }
    }
    return 0;
}

inline fn zero(a: const Num&, n: i64) -> bool {
    for i in n { if a.w[i & 127] != 0 { return false; } }
    return true;
}

inline fn sub_raw(a: const Num&, b: const Num&, n: i64) -> Num {
    var z = Num { .. }; var borrow: u64 = 0;
    for i in n {
        let idx = i & 127;
        let v = a.w[idx] - b.w[idx] - borrow;
        z.w[idx] = v & MASK; borrow = v >> 63;
    }
    return z;
}

inline fn add_raw(a: const Num&, b: const Num&, n: i64, z: Num&) -> u64 {
    var carry: u64 = 0;
    for i in n {
        let idx = i & 127;
        let v = a.w[idx] + b.w[idx] + carry;
        z.w[idx] = v & MASK; carry = v >> 32;
    }
    return carry;
}

inline fn add(f: const Field&, a: const Num&, b: const Num&) -> Num {
    var z = Num { .. }; let carry = add_raw(a, b, f.n, z);
    if carry != 0 || cmp(z, f.modulus, f.n) >= 0 { return sub_raw(z, f.modulus, f.n); }
    return z;
}

inline fn sub(f: const Field&, a: const Num&, b: const Num&) -> Num {
    let diff = sub_raw(a, b, f.n); if cmp(a, b, f.n) >= 0 { return diff; }
    var z = Num { .. }; add_raw(diff, f.modulus, f.n, z); return z;
}

fn enter(f: const Field&, x: const Num&) -> Num {
    var a = x; for j in 0..(32 * f.n) { a = add(f, a, a); } return a;
}

fn field(modulus: const u8[:]) -> Field {
    let m = load(modulus); var inv: u64 = 1; for j in 5 { inv *= 2 - m.w[0] * inv; }
    var f = Field { n: modulus.len >> 2, modulus: m, inv: (0 - inv) & MASK, one: Num { .. } };
    let one = small(1); f.one = enter(f, one); return f;
}

// CIOS Montgomery product (half scratch size, zero BCE, fused mul + reduce)
fn mul(f: const Field&, a: const Num&, b: const Num&) -> Num {
    var t: u64[256] = [0; 256];
    let n = f.n;
    let inv = f.inv;
    for i in n {
        let ai = a.w[i & 127];
        var c: u64 = 0;
        for j in n {
            let jj = j & 127;
            let v = t[jj] + ai * b.w[jj] + c;
            t[jj] = v & MASK; c = v >> 32;
        }
        let s1 = t[n & 255] + c;
        let t_n = s1 & MASK;
        let t_n1 = s1 >> 32;
        let q = (t[0] * inv) & MASK;
        let v0 = t[0] + q * f.modulus.w[0];
        var c2 = v0 >> 32;
        for j in 1..n {
            let jj = j & 127;
            let v = t[jj] + q * f.modulus.w[jj] + c2;
            t[(j - 1) & 127] = v & MASK; c2 = v >> 32;
        }
        let s2 = t_n + c2;
        t[(n - 1) & 127] = s2 & MASK;
        t[n & 255] = t_n1 + (s2 >> 32);
    }
    var z = Num { .. };
    for i in n { let ii = i & 127; z.w[ii] = t[ii]; }
    if t[n & 255] != 0 || cmp(z, f.modulus, n) >= 0 { return sub_raw(z, f.modulus, n); }
    return z;
}

inline fn leave(f: const Field&, a: const Num&) -> Num { let one = small(1); return mul(f, a, one); }
inline fn bit(a: const Num&, pos: i64) -> bool { return ((a.w[(pos >> 5) & 127] >> (pos & 31)) & 1) != 0; }
fn power(f: const Field&, base: const Num&, exponent: const Num&, bits: i64) -> Num {
    var v = f.one; var i = bits; while i > 0 { i -= 1; v = mul(f, v, v); if bit(exponent, i) { v = mul(f, v, base); } } return v;
}
