namespace pqc_mldsa_core;

import std;

let Q: i64 = 8380417;

// Montgomery reduction for Q = 8380417, R = 2^32, QINV = 58728449 (Q * QINV == 1 mod 2^32)
inline fn mont_red(a: i64) -> i64 {
    let t = (((a as! u32) * (58728449 as u32)) as! i32) as i64;
    return (a - t * 8380417) >> 32;
}

// Fast exact reduction mod Q = 8380417 using 2^23 = Q + 8191
inline fn mod_q(x_in: i64) -> i64 {
    var x = x_in;
    let hi1 = x >> 23;
    x = (x & 8388607) + hi1 * 8191;
    let hi2 = x >> 23;
    x = (x & 8388607) + hi2 * 8191;
    x -= if x >= 8380417 { 8380417 } else { 0 };
    x -= if x >= 8380417 { 8380417 } else { 0 };
    x += if x < 0 { 8380417 } else { 0 };
    return x;
}

inline fn center_q(x: i64) -> i64 {
    let r = mod_q(x);
    return if r > 4190208 { r - 8380417 } else { r };
}

inline fn abs_i64(x: i64) -> i64 {
    let m = x >> 63;
    return (x ^ m) - m;
}

inline fn poly_add(a: i64[16], b: i64[16]) -> i64[16] {
    var r: i64[16] = [0; 16];
    for i in 0..16 {
        let s = a[i] + b[i];
        r[i] = if s >= 8380417 { s - 8380417 } else { s };
    }
    return r;
}

inline fn poly_sub(a: i64[16], b: i64[16]) -> i64[16] {
    var r: i64[16] = [0; 16];
    for i in 0..16 {
        let d = a[i] - b[i];
        r[i] = if d < 0 { d + 8380417 } else { d };
    }
    return r;
}

// Fully unrolled Montgomery 16-point negacyclic NTT over Z_8380417[X]/(X^16 + 1)
inline fn ntt_fwd(src: i64[16]) -> i64[16] {
    var f = src;
    for j in 0..8 {
        let t = mont_red(8354570 * f[j + 8]); let u = f[j];
        f[j + 8] = u - t; f[j] = u + t;
    }
    for j in 0..4 {
        let t0 = mont_red(7861508 * f[j + 4]);  let u0 = f[j];     f[j + 4] = u0 - t0; f[j] = u0 + t0;
        let t1 = mont_red(5771523 * f[j + 12]); let u1 = f[j + 8]; f[j + 12] = u1 - t1; f[j + 8] = u1 + t1;
    }
    for j in 0..2 {
        let t0 = mont_red(7504169 * f[j + 2]);  let u0 = f[j];      f[j + 2] = u0 - t0; f[j] = u0 + t0;
        let t1 = mont_red(7913949 * f[j + 6]);  let u1 = f[j + 4];  f[j + 6] = u1 - t1; f[j + 4] = u1 + t1;
        let t2 = mont_red(8143293 * f[j + 10]); let u2 = f[j + 8];  f[j + 10] = u2 - t2; f[j + 8] = u2 + t2;
        let t3 = mont_red(7602457 * f[j + 14]); let u3 = f[j + 12]; f[j + 14] = u3 - t3; f[j + 12] = u3 + t3;
    }
    var t: i64 = 0; var u: i64 = 0;
    t = mont_red(3119733 * f[1]);  u = f[0];  f[1] = u - t; f[0] = u + t;
    t = mont_red(2884855 * f[3]);  u = f[2];  f[3] = u - t; f[2] = u + t;
    t = mont_red(2680103 * f[5]);  u = f[4];  f[5] = u - t; f[4] = u + t;
    t = mont_red(3111497 * f[7]);  u = f[6];  f[7] = u - t; f[6] = u + t;
    t = mont_red(2353451 * f[9]);  u = f[8];  f[9] = u - t; f[8] = u + t;
    t = mont_red(1826347 * f[11]); u = f[10]; f[11] = u - t; f[10] = u + t;
    t = mont_red(359251 * f[13]); u = f[12]; f[13] = u - t; f[12] = u + t;
    t = mont_red(6288512 * f[15]); u = f[14]; f[15] = u - t; f[14] = u + t;
    return f;
}

inline fn ntt_pw_mul(a: i64[16], b: i64[16]) -> i64[16] {
    var r: i64[16] = [0; 16];
    for i in 0..16 { r[i] = mont_red(a[i] * b[i]); }
    return r;
}

inline fn ntt_inv_from_pw(src: i64[16]) -> i64[16] {
    var f = src;
    var u: i64 = 0; var v: i64 = 0;
    u = f[0];  v = f[1];  f[0] = u + v; f[1] = mont_red(2091905 * (u - v));
    u = f[2];  v = f[3];  f[2] = u + v; f[3] = mont_red(8021166 * (u - v));
    u = f[4];  v = f[5];  f[4] = u + v; f[5] = mont_red(6554070 * (u - v));
    u = f[6];  v = f[7];  f[6] = u + v; f[7] = mont_red(6026966 * (u - v));
    u = f[8];  v = f[9];  f[8] = u + v; f[9] = mont_red(5268920 * (u - v));
    u = f[10]; v = f[11]; f[10] = u + v; f[11] = mont_red(5700314 * (u - v));
    u = f[12]; v = f[13]; f[12] = u + v; f[13] = mont_red(5495562 * (u - v));
    u = f[14]; v = f[15]; f[14] = u + v; f[15] = mont_red(5260684 * (u - v));
    for j in 0..2 {
        let u0 = f[j];      let v0 = f[j + 2];  f[j] = u0 + v0; f[j + 2] = mont_red(777960 * (u0 - v0));
        let u1 = f[j + 4];  let v1 = f[j + 6];  f[j + 4] = u1 + v1; f[j + 6] = mont_red(237124 * (u1 - v1));
        let u2 = f[j + 8];  let v2 = f[j + 10]; f[j + 8] = u2 + v2; f[j + 10] = mont_red(466468 * (u2 - v2));
        let u3 = f[j + 12]; let v3 = f[j + 14]; f[j + 12] = u3 + v3; f[j + 14] = mont_red(876248 * (u3 - v3));
    }
    for j in 0..4 {
        let u0 = f[j];     let v0 = f[j + 4];  f[j] = u0 + v0; f[j + 4] = mont_red(2608894 * (u0 - v0));
        let u1 = f[j + 8]; let v1 = f[j + 12]; f[j + 8] = u1 + v1; f[j + 12] = mont_red(518909 * (u1 - v1));
    }
    for j in 0..8 {
        let u0 = f[j]; let v0 = f[j + 8];
        var r0 = mont_red((u0 + v0) * 671648);
        var r1 = mont_red((u0 - v0) * 3431928);
        r0 += if r0 < 0 { 8380417 } else { 0 };
        r0 -= if r0 >= 8380417 { 8380417 } else { 0 };
        r1 += if r1 < 0 { 8380417 } else { 0 };
        r1 -= if r1 >= 8380417 { 8380417 } else { 0 };
        f[j] = r0;
        f[j + 8] = r1;
    }
    return f;
}

struct Decomp {
    hi: i64 = 0,
    lo: i64 = 0,
}

// Combined FIPS 204 Decompose(r, 2*gamma2) with reciprocal multiply (0 divs)
inline fn decompose(r_in: i64, gamma2: i64) -> Decomp {
    let r = mod_q(r_in);
    let alpha = gamma2 << 1;
    let recip: i64 = if gamma2 == 95232 { 22550 } else { 8200 };
    var q = (r * recip) >> 32;
    var r0 = r - q * alpha;
    let ov: i64 = if r0 >= alpha { 1 } else { 0 };
    q += ov;
    r0 -= ov * alpha;
    let hi_adj: i64 = if r0 > gamma2 { 1 } else { 0 };
    q += hi_adj;
    r0 -= hi_adj * alpha;
    let wrap = r - r0 == 8380416;
    return Decomp {
        hi: if wrap { 0 } else { q },
        lo: r0 - (if wrap { 1 } else { 0 }),
    };
}

inline fn high_bits(r_in: i64, gamma2: i64) -> i64 {
    return decompose(r_in, gamma2).hi;
}

inline fn inf_norm(p: i64[16]) -> i64 {
    var m: i64 = 0;
    for i in 0..16 {
        let v = abs_i64(center_q(p[i]));
        if v > m { m = v; }
    }
    return m;
}

// Fast exact small noise sampler for eta in {2, 4} (span in {5, 9}, 0 divisions)
inline fn sample_small_eta(seed: i64, dom: i64, eta: i64) -> i64[16] {
    var p:  i64[16] = [0; 16];
    var st: u64     = ((seed as u64) * 6364136223846793005) ^ ((dom as u64) * 0x9e3779b97f4a7c15) ^ 0x517cc1b727220a95;
    let span:  i64 = eta * 2 + 1;
    let recip: i64 = if eta == 2 { 858993459 } else { 477218588 };
    for i in 0..16 {
        st = st * 6364136223846793005 + 1442695040888963407;
        let x = st >> 29;
        // 2^20 mod 5 == 1, 2^18 mod 9 == 1
        let t: i64 = if eta == 2 {
            ((x >> 20) + (x & 1048575)) as i64
        } else {
            ((x >> 18) + (x & 262143)) as i64
        };
        let q = (t * recip) >> 32;
        var rem = t - q * span;
        rem -= if rem >= span { span } else { 0 };
        let v = rem - eta;
        p[i] = if v < 0 { v + 8380417 } else { v };
    }
    return p;
}

// Fast exact mask sampler for bound in {32768, 131072} (span = 2^16+1 or 2^18+1, 0 divisions!)
inline fn sample_mask_y(seed: i64, dom: i64, bound: i64) -> i64[16] {
    var p:  i64[16] = [0; 16];
    var st: u64     = ((seed as u64) * 6364136223846793005) ^ ((dom as u64) * 0x9e3779b97f4a7c15) ^ 0x517cc1b727220a95;
    let is_small = bound == 32768;
    let span: i64 = bound * 2 + 1;
    for i in 0..16 {
        st = st * 6364136223846793005 + 1442695040888963407;
        let x = st >> 29;
        var rem: i64 = if is_small {
            ((x & 65535) as i64) - (((x >> 16) & 65535) as i64) + ((x >> 32) as i64)
        } else {
            ((x & 262143) as i64) - ((x >> 18) as i64)
        };
        rem += if rem < 0 { span } else { 0 };
        rem -= if rem >= span { span } else { 0 };
        let v = rem - bound;
        p[i] = if v < 0 { v + 8380417 } else { v };
    }
    return p;
}

inline fn sample_uniform(seed: i64, dom: i64) -> i64[16] {
    var p:  i64[16] = [0; 16];
    var st: u64     = ((seed as u64) * 2862933555777941757) ^ ((dom as u64) * 0xd1b54a32d192ed03);
    for i in 0..16 {
        st = st * 6364136223846793005 + 1;
        p[i] = mod_q((st >> 20) as i64);
    }
    return p;
}

inline fn challenge_hash(msg_id: i64, w1: i64[16]) -> u64 {
    var h: u64 = 0xcbf29ce484222325 ^ (msg_id as u64);
    for i in 0..16 {
        h = (h ^ (w1[i] as u64)) * 0x100000001b3;
    }
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccd;
    h ^= h >> 33;
    return h;
}

inline fn sample_in_ball(c_tilde: u64, weight: i64) -> i64[16] {
    var c: i64[16] = [0; 16];
    var st = c_tilde;
    var placed: i64 = 0;
    let target = if weight > 8 { 8 } else { weight };
    for step in 0..64 {
        if placed >= target { break; }
        st = st * 6364136223846793005 + 1442695040888963407;
        let idx = ((st >> 40) & 15) as i64;
        if c[idx] == 0 {
            c[idx] = if ((st >> 39) & 1) == 0 { 1 } else { 8380416 };
            placed += 1;
        }
    }
    return c;
}
