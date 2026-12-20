import std;
import pqc_mldsa from "..";

fn main() {
    // 01. Valid ML-DSA-44 / 65 / 87 sign and verify
    let r44 = pqc_mldsa::sign_verify(44, 5, 1001, 0);
    assert(r44.ok && r44.rc == 0 && r44.challenge_match && r44.pk_bytes == 1312 && r44.sig_bytes == 2420);
    let r65 = pqc_mldsa::sign_verify(65, 9, 2002, 0);
    assert(r65.ok && r65.rc == 0 && r65.pk_bytes == 1952 && r65.sig_bytes == 3309);
    let r87 = pqc_mldsa::sign_verify(87, 13, 3003, 0);
    assert(r87.ok && r87.rc == 0 && r87.pk_bytes == 2592 && r87.sig_bytes == 4627);

    // 02. Tampering checks (message, norm bound, hint bound, invalid level)
    let bad_msg = pqc_mldsa::sign_verify(65, 9, 2002, 1);
    assert(!bad_msg.ok && bad_msg.rc == 4);
    assert(pqc_mldsa::mldsa_diagnostic(bad_msg.rc) == "Fiat-Shamir challenge hash mismatch (tampered signature or message)");

    let bad_norm = pqc_mldsa::sign_verify(65, 9, 2002, 2);
    assert(!bad_norm.ok && bad_norm.rc == 2);
    assert(pqc_mldsa::mldsa_diagnostic(bad_norm.rc) == "signature z infinity-norm exceeds gamma1 - beta bound");

    let bad_hint = pqc_mldsa::sign_verify(65, 9, 2002, 3);
    assert(!bad_hint.ok && bad_hint.rc == 3);

    // 03. Unsupported parameter set & deterministic replay
    let bad_lvl = pqc_mldsa::sign_verify(50, 1, 1, 0);
    assert(!bad_lvl.ok && bad_lvl.rc == 1);
    let r44_b = pqc_mldsa::sign_verify(44, 5, 1001, 0);
    assert(r44_b.ok && r44_b.z_norm == r44.z_norm);
    assert(pqc_mldsa::mldsa_diagnostic(5) == "signing rejection bound exhausted");
    print("E2E OK");
}
