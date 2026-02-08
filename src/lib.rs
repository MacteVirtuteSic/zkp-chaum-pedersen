// Implementation of the Chaum-Pedersen zero-knowledge proof
// ---------------------------------------------------------
// 2026-02-08
// Celian Fabas
// celian.fabas@gmail.com
// ---------------------------------------------------------

use num_bigint::{BigUint, RandBigInt};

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

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_verify() {
        let zkp = ZKPChaumPedersen {
            alpha: BigUint::from(4u32),
            beta: BigUint::from(9u32),
            p: BigUint::from(23u32),
            q: BigUint::from(11u32),
        };

        let x = BigUint::from(6u32);
        let k = BigUint::from(7u32);

        let c = BigUint::from(4u32);

        let y1 = ZKPChaumPedersen::exponentiate(&zkp.alpha, &x, &zkp.p);
        let y2 = ZKPChaumPedersen::exponentiate(&zkp.beta, &x, &zkp.p);
        assert_eq!(y1, BigUint::from(2u32));
        assert_eq!(y2, BigUint::from(3u32));

        let r1 = ZKPChaumPedersen::exponentiate(&zkp.alpha, &k, &zkp.p);
        let r2 = ZKPChaumPedersen::exponentiate(&zkp.beta, &k, &zkp.p);
        assert_eq!(r1, BigUint::from(8u32));
        assert_eq!(r2, BigUint::from(4u32));

        let s = zkp.solve(&k, &c, &x);
        assert_eq!(s, BigUint::from(5u32));

        let result = zkp.verify(&r1, &r2, &y1, &y2, &c, &s);
        assert!(result);

        let x_fake = BigUint::from(19u32);
        let s_fake = zkp.solve(&k, &c, &x_fake);
        let result = zkp.verify(&r1, &r2, &y1, &y2, &c, &s_fake);
        assert!(!result);
    }

    #[test]
    fn test_verify_random() {
        let zkp = ZKPChaumPedersen {
            alpha: BigUint::from(4u32),
            beta: BigUint::from(9u32),
            p: BigUint::from(23u32),
            q: BigUint::from(11u32),
        };

        let x = BigUint::from(6u32);
        let k = generate_random(&zkp.q);

        let c = generate_random(&zkp.q);

        let y1 = ZKPChaumPedersen::exponentiate(&zkp.alpha, &x, &zkp.p);
        let y2 = ZKPChaumPedersen::exponentiate(&zkp.beta, &x, &zkp.p);
        assert_eq!(y1, BigUint::from(2u32));
        assert_eq!(y2, BigUint::from(3u32));

        let r1 = ZKPChaumPedersen::exponentiate(&zkp.alpha, &k, &zkp.p);
        let r2 = ZKPChaumPedersen::exponentiate(&zkp.beta, &k, &zkp.p);

        let s = zkp.solve(&k, &c, &x);

        let result = zkp.verify(&r1, &r2, &y1, &y2, &c, &s);
        assert!(result);
    }

    #[test]
    fn rfc5114_2048bit_test() {
        // https://datatracker.ietf.org/doc/html/rfc5114#section-2.3
        // The hexadecimal value of the prime is:

        // p = 87A8E61D B4B6663C FFBBD19C 65195999 8CEEF608 660DD0F2
        //     5D2CEED4 435E3B00 E00DF8F1 D61957D4 FAF7DF45 61B2AA30
        //     16C3D911 34096FAA 3BF4296D 830E9A7C 209E0C64 97517ABD
        //     5A8A9D30 6BCF67ED 91F9E672 5B4758C0 22E0B1EF 4275BF7B
        //     6C5BFC11 D45F9088 B941F54E B1E59BB8 BC39A0BF 12307F5C
        //     4FDB70C5 81B23F76 B63ACAE1 CAA6B790 2D525267 35488A0E
        //     F13C6D9A 51BFA4AB 3AD83477 96524D8E F6A167B5 A41825D9
        //     67E144E5 14056425 1CCACB83 E6B486F6 B3CA3F79 71506026
        //     C0B857F6 89962856 DED4010A BD0BE621 C3A3960A 54E710C3
        //     75F26375 D7014103 A4B54330 C198AF12 6116D227 6E11715F
        //     693877FA D7EF09CA DB094AE9 1E1A1597

        // The hexadecimal value of the generator is:

        // g = 3FB32C9B 73134D0B 2E775066 60EDBD48 4CA7B18F 21EF2054
        //     07F4793A 1A0BA125 10DBC150 77BE463F FF4FED4A AC0BB555
        //     BE3A6C1B 0C6B47B1 BC3773BF 7E8C6F62 901228F8 C28CBB18
        //     A55AE313 41000A65 0196F931 C77A57F2 DDF463E5 E9EC144B
        //     777DE62A AAB8A862 8AC376D2 82D6ED38 64E67982 428EBC83
        //     1D14348F 6F2F9193 B5045AF2 767164E1 DFC967C1 FB3F2E55
        //     A4BD1BFF E83B9C80 D052B985 D182EA0A DB2A3B73 13D3FE14
        //     C8484B1E 052588B9 B7D2BBD2 DF016199 ECD06E15 57CD0915
        //     B3353BBB 64E0EC37 7FD02837 0DF92B52 C7891428 CDC67EB6
        //     184B523D 1DB246C3 2F630784 90F00EF8 D647D148 D4795451
        //     5E2327CF EF98C582 664B4C0F 6CC41659

        // The generator generates a prime-order subgroup of size:

        // q = 8CF83642 A709A097 B4479976 40129DA2 99B1A47D 1EB3750B
        //     A308B0FE 64F5FBD3

        let p=hex::decode("87A8E61DB4B6663CFFBBD19C651959998CEEF608660DD0F25D2CEED4435E3B00E00DF8F1D61957D4FAF7DF4561B2AA3016C3D91134096FAA3BF4296D830E9A7C209E0C6497517ABD5A8A9D306BCF67ED91F9E6725B4758C022E0B1EF4275BF7B6C5BFC11D45F9088B941F54EB1E59BB8BC39A0BF12307F5C4FDB70C581B23F76B63ACAE1CAA6B7902D52526735488A0EF13C6D9A51BFA4AB3AD8347796524D8EF6A167B5A41825D967E144E5140564251CCACB83E6B486F6B3CA3F7971506026C0B857F689962856DED4010ABD0BE621C3A3960A54E710C375F26375D7014103A4B54330C198AF126116D2276E11715F693877FAD7EF09CADB094AE91E1A1597").expect("could not convert p to hex");

        let q = hex::decode("8CF83642A709A097B447997640129DA299B1A47D1EB3750BA308B0FE64F5FBD3")
            .expect("could not convert q to hex");

        let alpha = hex::decode("3FB32C9B73134D0B2E77506660EDBD484CA7B18F21EF205407F4793A1A0BA12510DBC15077BE463FFF4FED4AAC0BB555BE3A6C1B0C6B47B1BC3773BF7E8C6F62901228F8C28CBB18A55AE31341000A650196F931C77A57F2DDF463E5E9EC144B777DE62AAAB8A8628AC376D282D6ED3864E67982428EBC831D14348F6F2F9193B5045AF2767164E1DFC967C1FB3F2E55A4BD1BFFE83B9C80D052B985D182EA0ADB2A3B7313D3FE14C8484B1E052588B9B7D2BBD2DF016199ECD06E1557CD0915B3353BBB64E0EC377FD028370DF92B52C7891428CDC67EB6184B523D1DB246C32F63078490F00EF8D647D148D47954515E2327CFEF98C582664B4C0F6CC41659").expect("could not convert g (alpha) to hex");
        let p = BigUint::from_bytes_be(&p);
        let q = BigUint::from_bytes_be(&q);
        let alpha = BigUint::from_bytes_be(&alpha);
        let beta = alpha.modpow(&generate_random(&q), &p);
        let zkp = ZKPChaumPedersen { alpha, beta, p, q };

        let x = generate_random(&zkp.q);
        let k = generate_random(&zkp.q);

        let c = generate_random(&zkp.q);

        let y1 = ZKPChaumPedersen::exponentiate(&zkp.alpha, &x, &zkp.p);
        let y2 = ZKPChaumPedersen::exponentiate(&zkp.beta, &x, &zkp.p);

        let r1 = ZKPChaumPedersen::exponentiate(&zkp.alpha, &k, &zkp.p);
        let r2 = ZKPChaumPedersen::exponentiate(&zkp.beta, &k, &zkp.p);

        let s = zkp.solve(&k, &c, &x);

        let result = zkp.verify(&r1, &r2, &y1, &y2, &c, &s);
        assert!(result);
    }
}
