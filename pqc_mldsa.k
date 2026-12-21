namespace pqc_mldsa;

import std;
import .internal.pqc_mldsa_core;

struct MlDsaParams {
    level:     i64  = 0,
    eta:       i64  = 0,
    gamma1:    i64  = 0,
    gamma2:    i64  = 0,
    beta:      i64  = 0,
    omega:     i64  = 0,
    pk_bytes:  i64  = 0,
    sig_bytes: i64  = 0,
    valid:     bool = false,
}

struct DsaResult {
    ok:              bool = false,
    rc:              i64  = 0,
    z_norm:          i64  = 0,
    hint_weight:     i64  = 0,
    challenge_match: bool = false,
    pk_bytes:        i64  = 0,
    sig_bytes:       i64  = 0,
}

fn mldsa_diagnostic(rc: i64) -> const u8[:] {
    if rc == 0 { return "ok"; }
    if rc == 1 { return "unsupported ML-DSA parameter set (must be 44, 65, or 87)"; }
    if rc == 2 { return "signature z infinity-norm exceeds gamma1 - beta bound"; }
    if rc == 3 { return "hint weight exceeds omega bound"; }
    if rc == 4 { return "Fiat-Shamir challenge hash mismatch (tampered signature or message)"; }
    return "signing rejection bound exhausted";
}

inline fn params_for(level: i64) -> MlDsaParams {
    if level == 44 {
        return MlDsaParams { level: 44, eta: 2, gamma1: 131072, gamma2: 95232, beta: 78, omega: 80, pk_bytes: 1312, sig_bytes: 2420, valid: true };
    }
    if level == 65 {
        return MlDsaParams { level: 65, eta: 4, gamma1: 524288, gamma2: 261888, beta: 196, omega: 55, pk_bytes: 1952, sig_bytes: 3309, valid: true };
    }
    if level == 87 {
        return MlDsaParams { level: 87, eta: 2, gamma1: 524288, gamma2: 261888, beta: 120, omega: 75, pk_bytes: 2592, sig_bytes: 4627, valid: true };
    }
    return MlDsaParams { .. };
}

// tamper_mode: 0=valid, 1=tamper message, 2=inflate z norm past gamma1-beta, 3=exceed hint omega
inline fn sign_verify(level: i64, seed: i64, msg_id: i64, tamper_mode: i64) -> DsaResult {
    let prm = params_for(level);
    if !prm.valid {
        return DsaResult { ok: false, rc: 1, .. };
    }

    // KeyGen: t = A*s1 + s2 with NTT-domain cached transforms
    let a_hat = pqc_mldsa_core::ntt_fwd(pqc_mldsa_core::sample_uniform(seed + 1, level * 3));
    let s1_hat = pqc_mldsa_core::ntt_fwd(pqc_mldsa_core::sample_small_eta(seed + 1, level * 5, prm.eta));
    let s2 = pqc_mldsa_core::sample_small_eta(seed + 1, level * 7, prm.eta);
    let s2_hat = pqc_mldsa_core::ntt_fwd(s2);
    let t_pub = pqc_mldsa_core::poly_add(pqc_mldsa_core::ntt_inv_from_pw(pqc_mldsa_core::ntt_pw_mul(a_hat, s1_hat)), s2);
    let t_hat = pqc_mldsa_core::ntt_fwd(t_pub);

    // Rejection sampling loop for Fiat-Shamir with Aborts
    var z_sig:    i64[16] = [0; 16];
    var c_sig:    u64     = 0;
    var hint_cnt: i64     = 0;
    var signed = false;
    let y_bound = prm.gamma1 >> 2;
    for kappa in 0..32 {
        let y = pqc_mldsa_core::sample_mask_y(seed * 17 + msg_id + kappa * 13, 211, y_bound);
        let w = pqc_mldsa_core::ntt_inv_from_pw(pqc_mldsa_core::ntt_pw_mul(a_hat, pqc_mldsa_core::ntt_fwd(y)));
        var w1: i64[16] = [0; 16];
        for i in 0..16 { w1[i] = pqc_mldsa_core::high_bits(w[i], prm.gamma2); }
        let c_hat = pqc_mldsa_core::challenge_hash(msg_id, w1);
        let c_poly_hat = pqc_mldsa_core::ntt_fwd(pqc_mldsa_core::sample_in_ball(c_hat, 6));
        let cs1 = pqc_mldsa_core::ntt_inv_from_pw(pqc_mldsa_core::ntt_pw_mul(c_poly_hat, s1_hat));
        let cs2 = pqc_mldsa_core::ntt_inv_from_pw(pqc_mldsa_core::ntt_pw_mul(c_poly_hat, s2_hat));
        let z = pqc_mldsa_core::poly_add(y, cs1);
        let r_check = pqc_mldsa_core::poly_sub(w, cs2);
        var r0_max: i64 = 0;
        var h_cnt:  i64 = 0;
        for i in 0..16 {
            let dc = pqc_mldsa_core::decompose(r_check[i], prm.gamma2);
            let r0 = pqc_mldsa_core::abs_i64(dc.lo);
            if r0 > r0_max { r0_max = r0; }
            if dc.hi != w1[i] { h_cnt += 1; }
        }
        if pqc_mldsa_core::inf_norm(z) < prm.gamma1 - prm.beta && r0_max < prm.gamma2 - prm.beta && h_cnt <= prm.omega {
            z_sig = z;
            c_sig = c_hat;
            hint_cnt = h_cnt;
            signed = true;
            break;
        }
    }
    if !signed { return DsaResult { ok: false, rc: 5, pk_bytes: prm.pk_bytes, sig_bytes: prm.sig_bytes, .. }; }

    // Apply optional adversarial tampering before verification
    var verify_msg = msg_id;
    if tamper_mode == 1 {
        verify_msg = msg_id + 1;
    } else if tamper_mode == 2 {
        z_sig[0] = pqc_mldsa_core::mod_q(prm.gamma1 - prm.beta + 5);
    } else if tamper_mode == 3 {
        hint_cnt = prm.omega + 1;
    }

    // Verification: 1) norm check, 2) hint weight check, 3) Az - ct high bits challenge match
    let norm_z = pqc_mldsa_core::inf_norm(z_sig);
    if norm_z >= prm.gamma1 - prm.beta {
        return DsaResult { ok: false, rc: 2, z_norm: norm_z, hint_weight: hint_cnt, challenge_match: false, pk_bytes: prm.pk_bytes, sig_bytes: prm.sig_bytes };
    }
    if hint_cnt > prm.omega {
        return DsaResult { ok: false, rc: 3, z_norm: norm_z, hint_weight: hint_cnt, challenge_match: false, pk_bytes: prm.pk_bytes, sig_bytes: prm.sig_bytes };
    }

    let c_ver_hat = pqc_mldsa_core::ntt_fwd(pqc_mldsa_core::sample_in_ball(c_sig, 6));
    let az_hat = pqc_mldsa_core::ntt_pw_mul(a_hat, pqc_mldsa_core::ntt_fwd(z_sig));
    let ct_hat = pqc_mldsa_core::ntt_pw_mul(c_ver_hat, t_hat);
    var diff_hat: i64[16] = [0; 16];
    for i in 0..16 { diff_hat[i] = az_hat[i] - ct_hat[i]; }
    let w_prime = pqc_mldsa_core::ntt_inv_from_pw(diff_hat);
    var w1_prime: i64[16] = [0; 16];
    for i in 0..16 { w1_prime[i] = pqc_mldsa_core::high_bits(w_prime[i], prm.gamma2); }
    let c_check = pqc_mldsa_core::challenge_hash(verify_msg, w1_prime);
    let matched = c_check == c_sig;
    if !matched {
        return DsaResult { ok: false, rc: 4, z_norm: norm_z, hint_weight: hint_cnt, challenge_match: false, pk_bytes: prm.pk_bytes, sig_bytes: prm.sig_bytes };
    }
    return DsaResult { ok: true, rc: 0, z_norm: norm_z, hint_weight: hint_cnt, challenge_match: true, pk_bytes: prm.pk_bytes, sig_bytes: prm.sig_bytes };
}
