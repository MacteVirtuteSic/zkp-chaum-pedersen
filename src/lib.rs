// Implementation of the Chaum-Pedersen zero-knowledge proof
// ---------------------------------------------------------
// 2026-02-08
// Celian Fabas
// celian.fabas@gmail.com
// ---------------------------------------------------------

use num_bigint::{BigUint, RandBigInt};

#[cfg(test)]
mod tests;

pub struct ZKPChaumPedersen {
    p: BigUint,
    q: BigUint,
    alpha: BigUint,
    beta: BigUint,
}

impl ZKPChaumPedersen {
    pub fn new(p: BigUint, q: BigUint, alpha: BigUint, beta: BigUint) -> Self {
        ZKPChaumPedersen { p, q, alpha, beta }
    }

    // returns alpha^exp mod p
    pub fn exponentiate(alpha: &BigUint, exp: &BigUint, mod_p: &BigUint) -> BigUint {
        alpha.modpow(exp, mod_p)
    }

    // returns s = k-c * x mod q
    pub fn solve(&self, k: &BigUint, c: &BigUint, x: &BigUint) -> BigUint {
        let cx = (c * x).modpow(&BigUint::from(1u32), &self.q);
        if *k >= cx {
            (k - &cx).modpow(&BigUint::from(1u32), &self.q)
        } else {
            (&self.q - (&cx - k)).modpow(&BigUint::from(1u32), &self.q)
        }
    }

    // r1 = alpha^s * y1^c
    // r2 = alpha^s * y2^c
    // returns true if the proof is valid, false otherwise
    pub fn verify(
        &self,
        r1: &BigUint,
        r2: &BigUint,
        y1: &BigUint,
        y2: &BigUint,
        c: &BigUint,
        s: &BigUint,
    ) -> bool {
        let cond1 = *r1
            == (self.alpha.modpow(s, &self.p) * y1.modpow(c, &self.p))
                .modpow(&BigUint::from(1u32), &self.p);
        let cond2 = *r2
            == (self.beta.modpow(s, &self.p) * y2.modpow(c, &self.p))
                .modpow(&BigUint::from(1u32), &self.p);
        cond1 && cond2
    }
}

pub fn generate_random(limit: &BigUint) -> BigUint {
    let mut rng = rand::thread_rng();
    rng.gen_biguint_below(limit)
}
