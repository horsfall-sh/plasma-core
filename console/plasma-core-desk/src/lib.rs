// SPDX-License-Identifier: AGPL-3.0-only

//! The console desk (A-258): the one part of the console with a route.
//!
//! Slice 0 is sign-in and pass-through, and nothing else:
//!
//! - a browser signs in with a passkey that the signed device list names ([`list`], [`passkey`]),
//!   and holds a cookie for at most 12 hours ([`session`]);
//! - every call, and every open live stream, is checked against that cookie and against the list
//!   in force, so a device taken off the list is out at once ([`desk`]);
//! - a read call is parsed here and written out again to the reader as a plain `GET`
//!   ([`relay`]); the reader's answer goes back under this desk's own response head.
//!
//! The desk holds no bus identity and has nothing to send. It writes one small file: the highest
//! list number it has accepted, on storage that survives its pod.
//!
//! Every digest, signature check, message authentication code and random byte here is the
//! provider's, through `plasma-core-ossl-fips`: the desk uses the FIPS 140-3 validated OpenSSL
//! FIPS Provider 3.5.9 (CMVP #5586), operated outside its tested environment unless the host's
//! OS and CPU match a listed one. Without the provider the desk does not start. No passkey
//! library is used: the passkey answer is read here, field by field.

#![forbid(unsafe_code)]

pub mod b64;
pub mod desk;
pub mod http;
pub mod list;
pub mod passkey;
pub mod relay;
pub mod session;
pub mod sshsig;
pub mod when;

#[cfg(test)]
pub(crate) mod fixtures;
#[cfg(test)]
mod tool_test;
