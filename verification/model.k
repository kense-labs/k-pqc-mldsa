import std;
import pqc_mldsa from "..";

fn law(index: i64, expected: bool, actual: bool, post: bool) {
    print(index, " ", if expected { 1 } else { 0 }, " ", if actual { 1 } else { 0 }, " ", if post { 1 } else { 0 });
}

fn main() {
    let levels: i64[5] = [33, 44, 65, 87, 99];
    var idx: i64 = 0;
    for li in 0..5 {
        let lvl = levels[li];
        let valid_lvl = lvl == 44 || lvl == 65 || lvl == 87;
        for seed in 0..3 {
            for tamper in 0..4 {
                let res = pqc_mldsa::sign_verify(lvl, seed + 1, seed * 100 + li + 7, tamper);
                let exp = valid_lvl && tamper == 0;
                let post = if exp {
                    res.rc == 0 && res.challenge_match && res.pk_bytes > 0
                } else if !valid_lvl {
                    res.rc == 1 && !res.challenge_match
                } else if tamper == 1 {
                    res.rc == 4 && !res.challenge_match
                } else if tamper == 2 {
                    res.rc == 2 && !res.challenge_match
                } else {
                    res.rc == 3 && !res.challenge_match
                };
                law(idx, exp, res.ok, post);
                idx += 1;
            }
        }
    }
}
