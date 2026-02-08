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

    pub fn populate2048() -> (BigUint, BigUint, BigUint, BigUint) {
        let p = BigUint::from_bytes_be(&hex::decode("87A8E61DB4B6663CFFBBD19C651959998CEEF608660DD0F25D2CEED4435E3B00E00DF8F1D61957D4FAF7DF4561B2AA3016C3D91134096FAA3BF4296D830E9A7C209E0C6497517ABD5A8A9D306BCF67ED91F9E6725B4758C022E0B1EF4275BF7B6C5BFC11D45F9088B941F54EB1E59BB8BC39A0BF12307F5C4FDB70C581B23F76B63ACAE1CAA6B7902D52526735488A0EF13C6D9A51BFA4AB3AD8347796524D8EF6A167B5A41825D967E144E5140564251CCACB83E6B486F6B3CA3F7971506026C0B857F689962856DED4010ABD0BE621C3A3960A54E710C375F26375D7014103A4B54330C198AF126116D2276E11715F693877FAD7EF09CADB094AE91E1A1597").expect("could not convert p to hex"));

        let q = BigUint::from_bytes_be(
            &hex::decode("8CF83642A709A097B447997640129DA299B1A47D1EB3750BA308B0FE64F5FBD3")
                .expect("could not convert q to hex"),
        );

        let alpha = BigUint::from_bytes_be(&hex::decode("3FB32C9B73134D0B2E77506660EDBD484CA7B18F21EF205407F4793A1A0BA12510DBC15077BE463FFF4FED4AAC0BB555BE3A6C1B0C6B47B1BC3773BF7E8C6F62901228F8C28CBB18A55AE31341000A650196F931C77A57F2DDF463E5E9EC144B777DE62AAAB8A8628AC376D282D6ED3864E67982428EBC831D14348F6F2F9193B5045AF2767164E1DFC967C1FB3F2E55A4BD1BFFE83B9C80D052B985D182EA0ADB2A3B7313D3FE14C8484B1E052588B9B7D2BBD2DF016199ECD06E1557CD0915B3353BBB64E0EC377FD028370DF92B52C7891428CDC67EB6184B523D1DB246C32F63078490F00EF8D647D148D47954515E2327CFEF98C582664B4C0F6CC41659").expect("could not convert g (alpha) to hex"));

        let beta = alpha.modpow(&generate_random(&q), &p);

        (alpha, beta, p, q)
    }
}

pub fn generate_random(limit: &BigUint) -> BigUint {
    let mut rng = rand::thread_rng();
    rng.gen_biguint_below(limit)
}
