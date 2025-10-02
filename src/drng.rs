// SPDX-FileCopyrightText: 2025 Foundation Devices, Inc. <hello@foundation.xyz>
// SPDX-License-Identifier: GPL-3.0-or-later

use {
    digest::{core_api::XofReaderCoreWrapper, XofReader},
    rand::{CryptoRng, Error, RngCore},
    rand_core::impls::{next_u32_via_fill, next_u64_via_fill},
    sha3::{
        digest::{ExtendableOutput, Update},
        Shake256, Shake256ReaderCore,
    },
};

/// BIP85-DRNG-SHAKE256.
pub struct Drng(XofReaderCoreWrapper<Shake256ReaderCore>);

impl Drng {
    pub fn new(entropy: &[u8; 64]) -> Self {
        let mut shake256 = Shake256::default();
        shake256.update(entropy);
        Self(shake256.finalize_xof())
    }
}

impl RngCore for Drng {
    fn next_u32(&mut self) -> u32 {
        next_u32_via_fill(self)
    }

    fn next_u64(&mut self) -> u64 {
        next_u64_via_fill(self)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.read(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for Drng {}
