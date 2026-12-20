namespace pqc_mldsa_core;

import std;

let Q: i64 = 8380417;

fn mod_q(x: i64) -> i64 {
    var r = x % Q;
    if r < 0 { r += Q; }
    return r;
}

fn center_q(x: i64) -> i64 {
    let r = mod_q(x);
    if r > Q / 2 { return r - Q; }
    return r;
}

fn abs_i64(x: i64) -> i64 {
    return if x < 0 { -x } else { x };
}

fn poly_add(a: i64[16], b: i64[16]) -> i64[16] {
    var r: i64[16] = [0; 16];
    for i in 0..16 { r[i] = mod_q(a[i] + b[i]); }
    return r;
}

fn poly_sub(a: i64[16], b: i64[16]) -> i64[16] {
    var r: i64[16] = [0; 16];
    for i in 0..16 { r[i] = mod_q(a[i] - b[i]); }
    return r;
}

fn poly_mul(a: i64[16], b: i64[16]) -> i64[16] {
    var r: i64[16] = [0; 16];
    for i in 0..16 {
        for j in 0..16 {
            let p = (a[i] * b[j]) % Q;
            if i + j < 16 {
                r[i + j] = mod_q(r[i + j] + p);
            } else {
                r[i + j - 16] = mod_q(r[i + j - 16] - p);
            }
        }
    }
    return r;
}

// FIPS 204 HighBits(r, 2*gamma2)
fn high_bits(r_in: i64, gamma2: i64) -> i64 {
    let r = mod_q(r_in);
    let alpha = 2 * gamma2;
    var r0 = r % alpha;
    if r0 > gamma2 { r0 -= alpha; }
    if r - r0 == Q - 1 {
        return 0;
    }
    return (r - r0) / alpha;
}

fn low_bits(r_in: i64, gamma2: i64) -> i64 {
    let r = mod_q(r_in);
    let alpha = 2 * gamma2;
    var r0 = r % alpha;
    if r0 > gamma2 { r0 -= alpha; }
    if r - r0 == Q - 1 {
        return r0 - 1;
    }
    return r0;
}

fn inf_norm(p: i64[16]) -> i64 {
    var m: i64 = 0;
    for i in 0..16 {
        let v = abs_i64(center_q(p[i]));
        if v > m { m = v; }
    }
    return m;
}

fn sample_small(seed: i64, dom: i64, bound: i64) -> i64[16] {
    var p:  i64[16] = [0; 16];
    var st: u64     = ((seed as u64) * 6364136223846793005) ^ ((dom as u64) * 0x9e3779b97f4a7c15) ^ 0x517cc1b727220a95;
    let span = 2 * bound + 1;
    for i in 0..16 {
        st = st * 6364136223846793005 + 1442695040888963407;
        let v = ((st >> 29) % (span as u64)) as i64 - bound;
        p[i] = mod_q(v);
    }
    return p;
}

fn sample_uniform(seed: i64, dom: i64) -> i64[16] {
    var p:  i64[16] = [0; 16];
    var st: u64     = ((seed as u64) * 2862933555777941757) ^ ((dom as u64) * 0xd1b54a32d192ed03);
    for i in 0..16 {
        st = st * 6364136223846793005 + 1;
        p[i] = ((st >> 20) % (Q as u64)) as i64;
    }
    return p;
}

// Fiat-Shamir challenge hash c_tilde = H(msg || w1)
fn challenge_hash(msg_id: i64, w1: i64[16]) -> u64 {
    var h: u64 = 0xcbf29ce484222325 ^ (msg_id as u64);
    for i in 0..16 {
        h = (h ^ (w1[i] as u64)) * 0x100000001b3;
    }
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccd;
    h ^= h >> 33;
    return h;
}

// SampleInBall: sparse ternary challenge polynomial c in {-1, 0, 1}
fn sample_in_ball(c_tilde: u64, weight: i64) -> i64[16] {
    var c: i64[16] = [0; 16];
    var st = c_tilde;
    var placed: i64 = 0;
    let target = if weight > 8 { 8 } else { weight };
    for step in 0..64 {
        if placed >= target { break; }
        st = st * 6364136223846793005 + 1442695040888963407;
        let idx = ((st >> 40) % 16) as i64;
        if c[idx] == 0 {
            let sign = if ((st >> 39) & 1) == 0 { 1 } else { Q - 1 };
            c[idx] = sign;
            placed += 1;
        }
    }
    return c;
}
