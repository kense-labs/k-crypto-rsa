namespace crypto_rsa;
import std;
import .internal.modular;
import .internal.digest_sha2;
struct PublicKey { n: modular::Field = modular::Field { n: 0, modulus: modular::Num { .. }, inv: 0, one: modular::Num { .. } }, exponent: u32 = 0 }
inline fn rsa_diagnostic(rc: i64) -> const u8[:] { if rc == 0 { return "ok"; } if rc == 1 { return "invalid public key"; } if rc == 2 { return "unsupported algorithm"; } if rc == 3 { return "invalid signature encoding"; } return "signature mismatch"; }
inline fn release(key: PublicKey&) { key = PublicKey { .. }; }
fn init(key: PublicKey&, modulus: const u8[:], exponent: u32) -> i64 {
    let mlen = modulus.len;
    if mlen != 256 && mlen != 384 && mlen != 512 { return 1; }
    if modulus[0] < 128 || (modulus[mlen - 1] & 1) == 0 || exponent < 3 || (exponent & 1) == 0 { return 1; }
    key.n = modular::field(modulus); key.exponent = exponent; return 0;
}
fn pkcs(em: const u8[:], hash: const u8[:]) -> bool {
    let der = "\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20";
    let elen = em.len;
    let split_at = elen - 52;
    if em[0] != 0 || em[1] != 1 || em[split_at] != 0 { return false; }
    for i in 2..split_at { if em[i] != 255 { return false; } }
    return em[split_at + 1..elen - 32] == der && em[elen - 32..elen] == hash;
}
fn pss(em: const u8[:], hash: const u8[:]) -> bool {
    let elen = em.len;
    let n = elen - 33;
    if em[0] >= 128 || em[elen - 1] != 188 { return false; }
    let h = em[n..n + 32]; var db: u8[512] = [0; 512];
    var base = digest_sha2::sha256_init(); digest_sha2::sha256_update(base, h);
    let blocks = (n + 31) >> 5;
    for i in 0..blocks {
        let counter: u8[4] = [0, 0, 0, i as! u8];
        var st = base; digest_sha2::sha256_update(st, counter[..]);
        let mask = digest_sha2::sha256_final(st);
        let o = i << 5;
        for j in 32 { let p = o + j; if p < n { db[p & 511] = mask[j] ^ em[p]; } }
    }
    db[0] &= 127;
    for i in 0..(n - 33) { if db[i & 511] != 0 { return false; } }
    if db[(n - 33) & 511] != 1 { return false; }
    let zero: u8[8] = [0; 8]; var st = digest_sha2::sha256_init(); digest_sha2::sha256_update(st, zero[..]);
    digest_sha2::sha256_update(st, hash); digest_sha2::sha256_update(st, db[n - 32..n]);
    let want = digest_sha2::sha256_final(st); return want[..] == h;
}
fn verify_rsa(key: const PublicKey&, algorithm: const u8[:], message: const u8[:], signature: const u8[:]) -> i64 {
    if key.exponent == 0 || (key.n.n != 64 && key.n.n != 96 && key.n.n != 128) { return 1; }
    if algorithm != "RS256" && algorithm != "PS256" { return 2; }
    let slen = signature.len;
    if slen != key.n.n * 4 { return 3; }
    let x = modular::load(signature); if modular::cmp(x, key.n.modulus, key.n.n) >= 0 { return 3; }
    let base = modular::enter(key.n, x); let exp = modular::small(key.exponent); let v = modular::power(key.n, base, exp, 32);
    var em: u8[512] = [0; 512]; let normal = modular::leave(key.n, v);
    let em_sl = em[0..slen]; modular::store(normal, em_sl);
    let hash = digest_sha2::sha256(message);
    let ok = if algorithm == "RS256" { pkcs(em_sl, hash[..]) } else { pss(em_sl, hash[..]) };
    return if ok { 0 } else { 4 };
}
