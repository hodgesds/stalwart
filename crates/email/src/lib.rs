/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

#![warn(clippy::large_futures)]

pub mod cache;

#[cfg(not(feature = "enterprise"))]
pub mod community_recovery;

#[cfg(feature = "enterprise")]
pub mod community_recovery {
    pub fn initialize() -> Result<(), &'static str> {
        if std::env::var_os("STALWART_COMMUNITY_RECOVERY_FILE").is_some() {
            Err("Community recovery policy is not supported in Enterprise builds")
        } else {
            Ok(())
        }
    }
}

pub mod identity;
pub mod mailbox;
pub mod message;
pub mod presence;
pub mod push;
pub mod sieve;
pub mod submission;
