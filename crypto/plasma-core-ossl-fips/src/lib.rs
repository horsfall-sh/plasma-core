// SPDX-License-Identifier: AGPL-3.0-only

//! The one crate that calls OpenSSL: a small safe interface for suite 2, and for the console
//! desk's sign-in, to the OpenSSL FIPS Provider 3.5.9 (CMVP #5586).
//!
//! The rules it keeps, all fail closed:
//! - every algorithm is fetched with `provider=fips,fips=yes`;
//! - each public entry point first checks that the provider serving that query is `fips`, version
//!   3.5.9, and returns [`Error::Unavailable`] otherwise;
//! - the module's approved indicator is read after each seal, open, encapsulation, key agreement,
//!   derivation, signing and message authentication code, and anything but 1 is
//!   [`Error::NotApproved`]. It is not read after an ML-KEM decapsulation or a signature
//!   verification, and a digest has none to read;
//! - no function takes an IV for sealing or randomness for ML-KEM: the module makes both.
//!
//! Only functions that exist since OpenSSL 3.0 are declared, so the crate links against any
//! OpenSSL 3 libcrypto; without the 3.5.9 provider active it refuses everything.

mod ffi;

use std::ffi::{CStr, c_char, c_int, c_uint};
use std::fmt;
use std::ptr::{NonNull, null, null_mut};

use zeroize::{Zeroize, Zeroizing};

const PROPQ: &CStr = c"provider=fips,fips=yes";
const PROVIDER_NAME: &CStr = c"fips";
const PROVIDER_VERSION: &CStr = c"3.5.9";
const INDICATOR: &CStr = c"fips-indicator";

// EVP_PKEY_fromdata selections
const PRIVATE_KEY: c_int = 0x85;
const PUBLIC_KEY: c_int = 0x86;
const KEYPAIR: c_int = 0x87;

const GCM_GET_TAG: c_int = 0x10;
const GCM_SET_TAG: c_int = 0x11;

const HKDF_EXTRACT_ONLY: c_int = 1;
const HKDF_EXPAND_ONLY: c_int = 2;

const DRBG_STRENGTH: c_uint = 256;

pub const EC_SCALAR_LEN: usize = 48;
pub const EC_POINT_LEN: usize = 97;
pub const MLKEM_DK_LEN: usize = 3168;
pub const MLKEM_EK_LEN: usize = 1568;
pub const MLKEM_CT_LEN: usize = 1568;
pub const MLDSA_PK_LEN: usize = 2592;
pub const MLDSA_SIG_LEN: usize = 4627;
pub const ED25519_PK_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;
/// An uncompressed P-256 point: `04`, then x and y.
pub const P256_POINT_LEN: usize = 65;
pub const SHA256_LEN: usize = 32;
pub const SHA512_LEN: usize = 64;
pub const GCM_IV_LEN: usize = 12;
pub const GCM_TAG_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The FIPS provider 3.5.9 is not the one serving this query.
    Unavailable,
    /// The module did not mark the operation approved.
    NotApproved,
    /// A key, point or ciphertext of a key was refused.
    Key,
    /// The operation failed: a bad tag or signature, a bad length, or a library fault.
    Op,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unavailable => "OpenSSL FIPS provider 3.5.9 is not active",
            Self::NotApproved => "the FIPS module did not mark the operation approved",
            Self::Key => "key refused",
            Self::Op => "cryptographic operation failed",
        })
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

/// Drop the library's error queue and return `e`.
fn fail(e: Error) -> Error {
    // SAFETY: takes no argument and touches only this thread's error queue.
    unsafe { ffi::ERR_clear_error() };
    e
}

fn check(ret: c_int, e: Error) -> Result<()> {
    if ret == 1 { Ok(()) } else { Err(fail(e)) }
}

/// A library object freed on drop.
struct Owned<T> {
    ptr: NonNull<T>,
    free: unsafe extern "C" fn(*mut T),
}

impl<T> Owned<T> {
    fn new(ptr: *mut T, free: unsafe extern "C" fn(*mut T), e: Error) -> Result<Self> {
        match NonNull::new(ptr) {
            Some(ptr) => Ok(Self { ptr, free }),
            None => Err(fail(e)),
        }
    }

    fn get(&self) -> *mut T {
        self.ptr.as_ptr()
    }
}

impl<T> Drop for Owned<T> {
    fn drop(&mut self) {
        // SAFETY: `ptr` came from the constructor that pairs with `free` and is freed only here.
        unsafe { (self.free)(self.ptr.as_ptr()) }
    }
}

// The parameter builders store a pointer to the data and do not copy it: every array built from
// them is used before the borrowed data goes out of scope. The library does not write through the
// pointers of parameters that are only set.

fn p_end() -> ffi::OSSL_PARAM {
    // SAFETY: no arguments.
    unsafe { ffi::OSSL_PARAM_construct_end() }
}

fn p_str(key: &'static CStr, value: &'static CStr) -> ffi::OSSL_PARAM {
    // SAFETY: both strings are NUL-terminated and live for the program.
    unsafe { ffi::OSSL_PARAM_construct_utf8_string(key.as_ptr(), value.as_ptr().cast_mut(), 0) }
}

fn p_bytes(key: &'static CStr, value: &[u8]) -> ffi::OSSL_PARAM {
    // SAFETY: pointer and length come from one slice.
    unsafe { ffi::OSSL_PARAM_construct_octet_string(key.as_ptr(), value.as_ptr().cast_mut().cast(), value.len()) }
}

/// An unsigned integer in the machine's byte order.
fn p_uint(key: &'static CStr, value: &mut [u8]) -> ffi::OSSL_PARAM {
    // SAFETY: pointer and length come from one slice.
    unsafe { ffi::OSSL_PARAM_construct_BN(key.as_ptr(), value.as_mut_ptr(), value.len()) }
}

fn p_int(key: &'static CStr, value: &mut c_int) -> ffi::OSSL_PARAM {
    // SAFETY: the pointer is to one c_int.
    unsafe { ffi::OSSL_PARAM_construct_int(key.as_ptr(), value) }
}

/// Read the approved indicator through `get`. It starts at 0, so an operation that does not
/// report one is refused.
fn approved(get: impl FnOnce(*mut ffi::OSSL_PARAM) -> c_int) -> Result<()> {
    let mut value: c_int = 0;
    let mut params = [p_int(INDICATOR, &mut value), p_end()];
    check(get(params.as_mut_ptr()), Error::NotApproved)?;
    if value == 1 {
        Ok(())
    } else {
        Err(fail(Error::NotApproved))
    }
}

fn length(data: &[u8]) -> Result<c_int> {
    c_int::try_from(data.len()).map_err(|_| Error::Op)
}

/// Ok only when the FIPS provider 3.5.9 is the one serving this crate's queries.
pub fn require_fips() -> Result<()> {
    // SAFETY: clears this thread's error queue.
    unsafe { ffi::ERR_clear_error() };
    let cipher = cipher()?;
    // SAFETY: `cipher` is a live fetched cipher; the provider pointer is borrowed from it and the
    // name and version are read while it is alive.
    unsafe {
        let provider = ffi::EVP_CIPHER_get0_provider(cipher.get());
        if provider.is_null() {
            return Err(fail(Error::Unavailable));
        }
        let name = ffi::OSSL_PROVIDER_get0_name(provider);
        if name.is_null() || CStr::from_ptr(name) != PROVIDER_NAME {
            return Err(fail(Error::Unavailable));
        }
        let mut version: *mut c_char = null_mut();
        let mut params = [
            ffi::OSSL_PARAM_construct_utf8_ptr(c"version".as_ptr(), &mut version, 0),
            p_end(),
        ];
        check(
            ffi::OSSL_PROVIDER_get_params(provider, params.as_mut_ptr()),
            Error::Unavailable,
        )?;
        if version.is_null() || CStr::from_ptr(version) != PROVIDER_VERSION {
            return Err(fail(Error::Unavailable));
        }
    }
    Ok(())
}

fn cipher() -> Result<Owned<ffi::EVP_CIPHER>> {
    // SAFETY: static NUL-terminated strings, default library context.
    let ptr = unsafe { ffi::EVP_CIPHER_fetch(null_mut(), c"AES-256-GCM".as_ptr(), PROPQ.as_ptr()) };
    Owned::new(ptr, ffi::EVP_CIPHER_free, Error::Unavailable)
}

// ---- keys ----

/// An asymmetric key held by the module.
pub struct Key(Owned<ffi::EVP_PKEY>);

// SAFETY: an EVP_PKEY is reference counted with atomics and may be used for operations from
// several threads as long as nobody changes it; this type never changes one after construction.
unsafe impl Send for Key {}
// SAFETY: as above, every method takes `&self` and only reads the key.
unsafe impl Sync for Key {}

impl Key {
    fn new(ptr: *mut ffi::EVP_PKEY) -> Result<Self> {
        Owned::new(ptr, ffi::EVP_PKEY_free, Error::Key).map(Self)
    }

    /// A context for one operation with this key.
    fn ctx(&self) -> Result<Owned<ffi::EVP_PKEY_CTX>> {
        // SAFETY: the key is live; the context takes its own reference.
        let ptr = unsafe { ffi::EVP_PKEY_CTX_new_from_pkey(null_mut(), self.0.get(), PROPQ.as_ptr()) };
        Owned::new(ptr, ffi::EVP_PKEY_CTX_free, Error::Unavailable)
    }

    /// Copy an octet-string field whose length must be exactly `out.len()`.
    fn octets(&self, name: &'static CStr, out: &mut [u8]) -> Result<()> {
        let mut len = 0;
        // SAFETY: the library writes at most `out.len()` bytes into `out`.
        let ret = unsafe {
            ffi::EVP_PKEY_get_octet_string_param(self.0.get(), name.as_ptr(), out.as_mut_ptr(), out.len(), &mut len)
        };
        check(ret, Error::Key)?;
        if len == out.len() {
            Ok(())
        } else {
            Err(fail(Error::Key))
        }
    }

    /// The raw public key of an ML-DSA or Ed25519 key.
    pub fn public(&self, out: &mut [u8]) -> Result<()> {
        require_fips()?;
        self.octets(c"pub", out)
    }

    pub fn ec_scalar(&self) -> Result<Zeroizing<[u8; EC_SCALAR_LEN]>> {
        require_fips()?;
        let mut bn = null_mut();
        // SAFETY: on success the library stores a new BIGNUM that the caller owns.
        let ret = unsafe { ffi::EVP_PKEY_get_bn_param(self.0.get(), c"priv".as_ptr(), &mut bn) };
        check(ret, Error::Key)?;
        let bn = Owned::new(bn, ffi::BN_clear_free, Error::Key)?;
        let mut out = Zeroizing::new([0u8; EC_SCALAR_LEN]);
        // SAFETY: `out` holds exactly the length passed.
        let n = unsafe { ffi::BN_bn2binpad(bn.get(), out.as_mut_ptr(), EC_SCALAR_LEN as c_int) };
        if usize::try_from(n).ok() == Some(EC_SCALAR_LEN) {
            Ok(out)
        } else {
            Err(fail(Error::Key))
        }
    }

    /// The uncompressed public point.
    pub fn ec_point(&self) -> Result<[u8; EC_POINT_LEN]> {
        require_fips()?;
        let mut out = [0u8; EC_POINT_LEN];
        self.octets(c"pub", &mut out)?;
        uncompressed(&out)?;
        Ok(out)
    }

    /// The ECDH shared secret with `peer`, whose public key the module validates first.
    pub fn ecdh(&self, peer: &Key) -> Result<Zeroizing<[u8; EC_SCALAR_LEN]>> {
        require_fips()?;
        let ctx = self.ctx()?;
        let mut out = Zeroizing::new([0u8; EC_SCALAR_LEN]);
        let mut len = out.len();
        // SAFETY: context and peer are live; `len` is the size of `out`.
        unsafe {
            check(ffi::EVP_PKEY_derive_init(ctx.get()), Error::Op)?;
            check(ffi::EVP_PKEY_derive_set_peer_ex(ctx.get(), peer.0.get(), 1), Error::Key)?;
            check(ffi::EVP_PKEY_derive(ctx.get(), out.as_mut_ptr(), &mut len), Error::Op)?;
        }
        if len != out.len() {
            return Err(fail(Error::Op));
        }
        // SAFETY: the context is live and `p` is a terminated parameter array.
        approved(|p| unsafe { ffi::EVP_PKEY_CTX_get_params(ctx.get(), p) })?;
        Ok(out)
    }

    /// The expanded ML-KEM decapsulation key.
    pub fn mlkem_dk(&self) -> Result<Zeroizing<Vec<u8>>> {
        require_fips()?;
        let mut out = Zeroizing::new(vec![0u8; MLKEM_DK_LEN]);
        self.octets(c"priv", &mut out)?;
        Ok(out)
    }

    /// ML-KEM encapsulation: `(ciphertext, shared secret)`.
    pub fn encapsulate(&self) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>)> {
        require_fips()?;
        let ctx = self.ctx()?;
        let mut ct = vec![0u8; MLKEM_CT_LEN];
        let mut secret = Zeroizing::new([0u8; 32]);
        let (mut ct_len, mut secret_len) = (ct.len(), secret.len());
        // SAFETY: each buffer is passed with its own size.
        unsafe {
            check(ffi::EVP_PKEY_encapsulate_init(ctx.get(), null()), Error::Op)?;
            check(
                ffi::EVP_PKEY_encapsulate(
                    ctx.get(),
                    ct.as_mut_ptr(),
                    &mut ct_len,
                    secret.as_mut_ptr(),
                    &mut secret_len,
                ),
                Error::Op,
            )?;
        }
        if ct_len != ct.len() || secret_len != secret.len() {
            return Err(fail(Error::Op));
        }
        // SAFETY: the context is live and `p` is a terminated parameter array.
        approved(|p| unsafe { ffi::EVP_PKEY_CTX_get_params(ctx.get(), p) })?;
        Ok((ct, secret))
    }

    /// ML-KEM decapsulation. A wrong ciphertext of the right length yields another secret.
    pub fn decapsulate(&self, ct: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
        require_fips()?;
        if ct.len() != MLKEM_CT_LEN {
            return Err(Error::Op);
        }
        let ctx = self.ctx()?;
        let mut secret = Zeroizing::new([0u8; 32]);
        let mut len = secret.len();
        // SAFETY: each buffer is passed with its own size.
        unsafe {
            check(ffi::EVP_PKEY_decapsulate_init(ctx.get(), null()), Error::Op)?;
            check(
                ffi::EVP_PKEY_decapsulate(ctx.get(), secret.as_mut_ptr(), &mut len, ct.as_ptr(), ct.len()),
                Error::Op,
            )?;
        }
        if len != secret.len() {
            return Err(fail(Error::Op));
        }
        Ok(secret)
    }

    /// Sign `msg` (ML-DSA with the empty context, or Ed25519) into `out`, which must be exactly
    /// the signature length.
    pub fn sign(&self, msg: &[u8], out: &mut [u8]) -> Result<()> {
        require_fips()?;
        // SAFETY: no arguments.
        let md = Owned::new(unsafe { ffi::EVP_MD_CTX_new() }, ffi::EVP_MD_CTX_free, Error::Op)?;
        // owned by `md`
        let mut pctx = null_mut();
        let mut len = out.len();
        // SAFETY: contexts and key are live; buffers are passed with their own sizes.
        unsafe {
            check(
                ffi::EVP_DigestSignInit_ex(
                    md.get(),
                    &mut pctx,
                    null(),
                    null_mut(),
                    PROPQ.as_ptr(),
                    self.0.get(),
                    null(),
                ),
                Error::Op,
            )?;
            check(
                ffi::EVP_DigestSign(md.get(), out.as_mut_ptr(), &mut len, msg.as_ptr(), msg.len()),
                Error::Op,
            )?;
        }
        if len != out.len() || pctx.is_null() {
            return Err(fail(Error::Op));
        }
        // SAFETY: `pctx` lives as long as `md`.
        approved(|p| unsafe { ffi::EVP_PKEY_CTX_get_params(pctx, p) })
    }

    /// Verify a signature over `msg` (ML-DSA with the empty context, or Ed25519).
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<()> {
        self.verify_md(None, msg, sig)
    }

    /// Verify an ECDSA signature over `msg` with SHA-256. `sig` is the DER form: a sequence of
    /// the two integers.
    pub fn verify_ecdsa_sha256(&self, msg: &[u8], sig: &[u8]) -> Result<()> {
        self.verify_md(Some(c"SHA2-256"), msg, sig)
    }

    /// `md_name` is the digest the signature scheme hashes the message with; a scheme that
    /// takes the message whole has none.
    fn verify_md(&self, md_name: Option<&'static CStr>, msg: &[u8], sig: &[u8]) -> Result<()> {
        require_fips()?;
        let md_name = md_name.map_or(null(), CStr::as_ptr);
        // SAFETY: no arguments.
        let md = Owned::new(unsafe { ffi::EVP_MD_CTX_new() }, ffi::EVP_MD_CTX_free, Error::Op)?;
        // SAFETY: context and key are live; buffers are passed with their own sizes.
        unsafe {
            check(
                ffi::EVP_DigestVerifyInit_ex(
                    md.get(),
                    null_mut(),
                    md_name,
                    null_mut(),
                    PROPQ.as_ptr(),
                    self.0.get(),
                    null(),
                ),
                Error::Op,
            )?;
            check(
                ffi::EVP_DigestVerify(md.get(), sig.as_ptr(), sig.len(), msg.as_ptr(), msg.len()),
                Error::Op,
            )
        }
    }
}

fn named_ctx(name: &'static CStr) -> Result<Owned<ffi::EVP_PKEY_CTX>> {
    // SAFETY: static NUL-terminated strings, default library context.
    let ptr = unsafe { ffi::EVP_PKEY_CTX_new_from_name(null_mut(), name.as_ptr(), PROPQ.as_ptr()) };
    Owned::new(ptr, ffi::EVP_PKEY_CTX_free, Error::Unavailable)
}

/// Import a key. `params` must end with `p_end()`.
fn import(name: &'static CStr, selection: c_int, params: &mut [ffi::OSSL_PARAM]) -> Result<Key> {
    let ctx = named_ctx(name)?;
    let mut pkey = null_mut();
    // SAFETY: the parameter array is terminated and its data is alive in the caller.
    unsafe {
        check(ffi::EVP_PKEY_fromdata_init(ctx.get()), Error::Op)?;
        check(
            ffi::EVP_PKEY_fromdata(ctx.get(), &mut pkey, selection, params.as_mut_ptr()),
            Error::Key,
        )?;
    }
    Key::new(pkey)
}

/// Generate a key. `params`, if not empty, must end with `p_end()`.
fn generate(name: &'static CStr, params: &[ffi::OSSL_PARAM]) -> Result<Key> {
    let ctx = named_ctx(name)?;
    let mut pkey = null_mut();
    // SAFETY: the context is live; the parameter array, when passed, is terminated.
    unsafe {
        check(ffi::EVP_PKEY_keygen_init(ctx.get()), Error::Op)?;
        if !params.is_empty() {
            check(ffi::EVP_PKEY_CTX_set_params(ctx.get(), params.as_ptr()), Error::Op)?;
        }
        check(ffi::EVP_PKEY_generate(ctx.get(), &mut pkey), Error::Op)?;
    }
    Key::new(pkey)
}

/// Only the uncompressed form: no compressed or hybrid points.
fn uncompressed(point: &[u8]) -> Result<()> {
    if point.len() == EC_POINT_LEN && point[0] == 0x04 {
        Ok(())
    } else {
        Err(Error::Key)
    }
}

/// A P-384 private key from its big-endian scalar. With `point`, the module also checks that the
/// two belong together; without it the key can only be used for key agreement.
pub fn ec_p384_private(scalar: &[u8; EC_SCALAR_LEN], point: Option<&[u8]>) -> Result<Key> {
    require_fips()?;
    let mut native = Zeroizing::new(*scalar);
    if cfg!(target_endian = "little") {
        native.reverse();
    }
    let group = p_str(c"group", c"P-384");
    let scalar = p_uint(c"priv", native.as_mut_slice());
    let Some(point) = point else {
        return import(c"EC", PRIVATE_KEY, &mut [group, scalar, p_end()]);
    };
    uncompressed(point)?;
    let key = import(c"EC", KEYPAIR, &mut [group, scalar, p_bytes(c"pub", point), p_end()])?;
    let ctx = key.ctx()?;
    // SAFETY: the context is live.
    check(unsafe { ffi::EVP_PKEY_pairwise_check(ctx.get()) }, Error::Key)?;
    Ok(key)
}

/// A P-384 public key from its uncompressed point.
pub fn ec_p384_public(point: &[u8]) -> Result<Key> {
    require_fips()?;
    uncompressed(point)?;
    import(
        c"EC",
        PUBLIC_KEY,
        &mut [p_str(c"group", c"P-384"), p_bytes(c"pub", point), p_end()],
    )
}

/// A P-256 verification key from its uncompressed point. The module checks that the point is
/// on the curve.
pub fn ec_p256_public(point: &[u8]) -> Result<Key> {
    require_fips()?;
    if point.len() != P256_POINT_LEN || point[0] != 0x04 {
        return Err(Error::Key);
    }
    let key = import(
        c"EC",
        PUBLIC_KEY,
        &mut [p_str(c"group", c"P-256"), p_bytes(c"pub", point), p_end()],
    )?;
    let ctx = key.ctx()?;
    // SAFETY: the context is live.
    check(unsafe { ffi::EVP_PKEY_public_check(ctx.get()) }, Error::Key)?;
    Ok(key)
}

pub fn ec_p384_generate() -> Result<Key> {
    require_fips()?;
    generate(c"EC", &[p_str(c"group", c"P-384"), p_end()])
}

/// An ML-KEM-1024 decapsulation key from its expanded bytes.
pub fn mlkem_private(dk: &[u8]) -> Result<Key> {
    require_fips()?;
    if dk.len() != MLKEM_DK_LEN {
        return Err(Error::Key);
    }
    import(c"ML-KEM-1024", KEYPAIR, &mut [p_bytes(c"priv", dk), p_end()])
}

/// An ML-KEM-1024 encapsulation key.
pub fn mlkem_public(ek: &[u8]) -> Result<Key> {
    require_fips()?;
    if ek.len() != MLKEM_EK_LEN {
        return Err(Error::Key);
    }
    import(c"ML-KEM-1024", PUBLIC_KEY, &mut [p_bytes(c"pub", ek), p_end()])
}

pub fn mlkem_generate() -> Result<Key> {
    require_fips()?;
    generate(c"ML-KEM-1024", &[])
}

/// An ML-DSA-87 signing key from its 32-byte seed.
pub fn mldsa_from_seed(seed: &[u8; 32]) -> Result<Key> {
    require_fips()?;
    import(c"ML-DSA-87", KEYPAIR, &mut [p_bytes(c"seed", seed), p_end()])
}

/// An ML-DSA-87 verification key.
pub fn mldsa_public(pk: &[u8]) -> Result<Key> {
    require_fips()?;
    if pk.len() != MLDSA_PK_LEN {
        return Err(Error::Key);
    }
    import(c"ML-DSA-87", PUBLIC_KEY, &mut [p_bytes(c"pub", pk), p_end()])
}

/// An Ed25519 signing key from its 32-byte seed.
pub fn ed25519_from_seed(seed: &[u8; 32]) -> Result<Key> {
    require_fips()?;
    // SAFETY: the pointer and length are those of `seed`.
    let ptr = unsafe {
        ffi::EVP_PKEY_new_raw_private_key_ex(
            null_mut(),
            c"ED25519".as_ptr(),
            PROPQ.as_ptr(),
            seed.as_ptr(),
            seed.len(),
        )
    };
    Key::new(ptr)
}

/// An Ed25519 verification key from its 32 bytes.
pub fn ed25519_public(pk: &[u8; ED25519_PK_LEN]) -> Result<Key> {
    require_fips()?;
    // SAFETY: the pointer and length are those of `pk`.
    let ptr = unsafe {
        ffi::EVP_PKEY_new_raw_public_key_ex(null_mut(), c"ED25519".as_ptr(), PROPQ.as_ptr(), pk.as_ptr(), pk.len())
    };
    Key::new(ptr)
}

// ---- digests and message authentication ----

/// One digest of `data`. `N` must be the length of the digest `name` names: the library writes
/// that many bytes.
fn digest<const N: usize>(name: &'static CStr, data: &[u8]) -> Result<[u8; N]> {
    require_fips()?;
    let mut out = [0u8; N];
    let mut len = 0usize;
    // SAFETY: static NUL-terminated strings, default library context; `data` is passed with its
    // own length, and `out` holds the whole digest (see the two callers).
    let ret = unsafe {
        ffi::EVP_Q_digest(
            null_mut(),
            name.as_ptr(),
            PROPQ.as_ptr(),
            data.as_ptr().cast(),
            data.len(),
            out.as_mut_ptr(),
            &mut len,
        )
    };
    check(ret, Error::Op)?;
    if len == N { Ok(out) } else { Err(fail(Error::Op)) }
}

/// SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> Result<[u8; SHA256_LEN]> {
    digest(c"SHA2-256", data)
}

/// SHA-512 of `data`.
pub fn sha512(data: &[u8]) -> Result<[u8; SHA512_LEN]> {
    digest(c"SHA2-512", data)
}

/// HMAC with SHA-256. The module does not approve a key shorter than 112 bits, so such a key
/// is refused: by the module itself where it is set to, and otherwise here, by the indicator.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; SHA256_LEN]> {
    require_fips()?;
    // SAFETY: static NUL-terminated strings, default library context.
    let mac = unsafe { ffi::EVP_MAC_fetch(null_mut(), c"HMAC".as_ptr(), PROPQ.as_ptr()) };
    let mac = Owned::new(mac, ffi::EVP_MAC_free, Error::Unavailable)?;
    // SAFETY: `mac` is live; the context takes its own reference.
    let ctx = unsafe { ffi::EVP_MAC_CTX_new(mac.get()) };
    let ctx = Owned::new(ctx, ffi::EVP_MAC_CTX_free, Error::Op)?;
    let params = [p_str(c"digest", c"SHA2-256"), p_str(c"properties", PROPQ), p_end()];
    let mut out = [0u8; SHA256_LEN];
    let mut len = 0usize;
    // SAFETY: the context is live; the parameter array is terminated; every buffer is passed
    // with its own length.
    unsafe {
        check(
            ffi::EVP_MAC_init(ctx.get(), key.as_ptr(), key.len(), params.as_ptr()),
            Error::Op,
        )?;
        check(ffi::EVP_MAC_update(ctx.get(), data.as_ptr(), data.len()), Error::Op)?;
        check(
            ffi::EVP_MAC_final(ctx.get(), out.as_mut_ptr(), &mut len, out.len()),
            Error::Op,
        )?;
    }
    if len != out.len() {
        return Err(fail(Error::Op));
    }
    // SAFETY: the context is live and `p` is a terminated parameter array.
    approved(|p| unsafe { ffi::EVP_MAC_CTX_get_params(ctx.get(), p) })?;
    Ok(out)
}

// ---- key derivation ----

fn hkdf(mode: c_int, key: &[u8], other: (&'static CStr, &[u8]), out: &mut [u8]) -> Result<()> {
    require_fips()?;
    // SAFETY: static NUL-terminated strings, default library context.
    let kdf = unsafe { ffi::EVP_KDF_fetch(null_mut(), c"HKDF".as_ptr(), PROPQ.as_ptr()) };
    let kdf = Owned::new(kdf, ffi::EVP_KDF_free, Error::Unavailable)?;
    // SAFETY: `kdf` is live; the context takes its own reference.
    let ctx = unsafe { ffi::EVP_KDF_CTX_new(kdf.get()) };
    let ctx = Owned::new(ctx, ffi::EVP_KDF_CTX_free, Error::Op)?;
    let mut mode = mode;
    let params = [
        p_int(c"mode", &mut mode),
        p_str(c"digest", c"SHA2-384"),
        p_str(c"properties", PROPQ),
        p_bytes(c"key", key),
        p_bytes(other.0, other.1),
        p_end(),
    ];
    // SAFETY: the parameter array is terminated and its data is alive; `out` has the length passed.
    let ret = unsafe { ffi::EVP_KDF_derive(ctx.get(), out.as_mut_ptr(), out.len(), params.as_ptr()) };
    check(ret, Error::Op)?;
    // SAFETY: the context is live and `p` is a terminated parameter array.
    approved(|p| unsafe { ffi::EVP_KDF_CTX_get_params(ctx.get(), p) })
}

/// HKDF-SHA384 extract.
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> Result<Zeroizing<[u8; 48]>> {
    // RFC 5869: no salt means a hash length of zeros, and HMAC pads a short key with zeros, so the
    // result is the same. The module gets a key of a length it accepts.
    let salt = if salt.is_empty() { &[0u8; 48] } else { salt };
    let mut out = Zeroizing::new([0u8; 48]);
    hkdf(HKDF_EXTRACT_ONLY, ikm, (c"salt", salt), out.as_mut_slice())?;
    Ok(out)
}

/// HKDF-SHA384 expand.
pub fn hkdf_expand(prk: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
    hkdf(HKDF_EXPAND_ONLY, prk, (c"info", info), out)
}

// ---- random bytes ----

/// Fill `out` with secret bytes from a CTR-DRBG (AES-256) of the module, made for this call. On an
/// error `out` is all zeros.
pub fn drbg_secret(out: &mut [u8]) -> Result<()> {
    drbg_fill(out, DRBG_STRENGTH, DRBG_STRENGTH)
}

/// The two strengths are arguments so that a test can make each of the module's two calls fail.
fn drbg_fill(out: &mut [u8], instantiate_bits: c_uint, generate_bits: c_uint) -> Result<()> {
    let ret = require_fips().and_then(|()| drbg_generate(out, instantiate_bits, generate_bits));
    if ret.is_err() {
        out.zeroize();
    }
    ret
}

fn drbg_generate(out: &mut [u8], instantiate_bits: c_uint, generate_bits: c_uint) -> Result<()> {
    // SAFETY: static NUL-terminated strings, default library context.
    let rand = unsafe { ffi::EVP_RAND_fetch(null_mut(), c"CTR-DRBG".as_ptr(), PROPQ.as_ptr()) };
    let rand = Owned::new(rand, ffi::EVP_RAND_free, Error::Unavailable)?;
    // SAFETY: `rand` is live and the context takes its own reference. There is no parent: the seed
    // comes straight from libcrypto's seed source, outside the module, and the health test that
    // the module's own chain runs on seed bytes does not run for this instance.
    let ctx = unsafe { ffi::EVP_RAND_CTX_new(rand.get(), null_mut()) };
    let ctx = Owned::new(ctx, ffi::EVP_RAND_CTX_free, Error::Op)?;
    let params = [p_str(c"cipher", c"AES-256-CTR"), p_str(c"properties", PROPQ), p_end()];
    // SAFETY: the context is live, there is no personalisation string, and the parameter array is
    // terminated and its data is static.
    let ret = unsafe { ffi::EVP_RAND_instantiate(ctx.get(), instantiate_bits, 0, null(), 0, params.as_ptr()) };
    check(ret, Error::Op)?;
    // SAFETY: `out` has the length passed; there is no additional input.
    let ret = unsafe { ffi::EVP_RAND_generate(ctx.get(), out.as_mut_ptr(), out.len(), generate_bits, 0, null(), 0) };
    check(ret, Error::Op)
}

// ---- AES-256-GCM ----

fn cipher_ctx(key: &[u8; 32], iv: Option<&[u8]>, encrypt: bool) -> Result<Owned<ffi::EVP_CIPHER_CTX>> {
    let cipher = cipher()?;
    // SAFETY: no arguments.
    let ctx = unsafe { ffi::EVP_CIPHER_CTX_new() };
    let ctx = Owned::new(ctx, ffi::EVP_CIPHER_CTX_free, Error::Op)?;
    let iv = iv.map_or(null(), <[u8]>::as_ptr);
    // SAFETY: the key is 32 bytes and the IV, when given, 12 (checked by the one caller that
    // gives one); the context keeps its own reference to the cipher.
    let ret =
        unsafe { ffi::EVP_CipherInit_ex2(ctx.get(), cipher.get(), key.as_ptr(), iv, c_int::from(encrypt), null()) };
    check(ret, Error::Op)?;
    Ok(ctx)
}

/// Feed `input` to the cipher. With no `out` the bytes are associated data.
fn update(ctx: &Owned<ffi::EVP_CIPHER_CTX>, out: Option<&mut [u8]>, input: &[u8]) -> Result<()> {
    if input.is_empty() {
        return Ok(());
    }
    let out = match out {
        Some(out) if out.len() == input.len() => out.as_mut_ptr(),
        Some(_) => return Err(Error::Op),
        None => null_mut(),
    };
    let mut n = 0;
    // SAFETY: GCM writes as many bytes as it reads, and `out` was checked to hold that many.
    let ret = unsafe { ffi::EVP_CipherUpdate(ctx.get(), out, &mut n, input.as_ptr(), length(input)?) };
    check(ret, Error::Op)?;
    if usize::try_from(n).ok() == Some(input.len()) {
        Ok(())
    } else {
        Err(fail(Error::Op))
    }
}

fn finish(ctx: &Owned<ffi::EVP_CIPHER_CTX>) -> Result<()> {
    let mut rest = [0u8; 16];
    let mut n = 0;
    // SAFETY: GCM writes nothing here; `rest` is a block in any case.
    let ret = unsafe { ffi::EVP_CipherFinal_ex(ctx.get(), rest.as_mut_ptr(), &mut n) };
    check(ret, Error::Op)
}

/// Seal `pt`. The module makes the IV. Returns IV (12), then ciphertext, then tag (16).
pub fn gcm_seal(key: &[u8; 32], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
    require_fips()?;
    let ctx = cipher_ctx(key, None, true)?;
    let mut out = vec![0u8; GCM_IV_LEN + pt.len() + GCM_TAG_LEN];
    let (iv, rest) = out.split_at_mut(GCM_IV_LEN);
    let (body, tag) = rest.split_at_mut(pt.len());
    update(&ctx, None, aad)?;
    update(&ctx, Some(body), pt)?;
    finish(&ctx)?;
    // SAFETY: `iv` and `tag` are passed with their own lengths.
    unsafe {
        check(
            ffi::EVP_CIPHER_CTX_get_updated_iv(ctx.get(), iv.as_mut_ptr().cast(), iv.len()),
            Error::Op,
        )?;
        check(
            ffi::EVP_CIPHER_CTX_ctrl(ctx.get(), GCM_GET_TAG, GCM_TAG_LEN as c_int, tag.as_mut_ptr().cast()),
            Error::Op,
        )?;
    }
    // SAFETY: the context is live and `p` is a terminated parameter array.
    approved(|p| unsafe { ffi::EVP_CIPHER_CTX_get_params(ctx.get(), p) })?;
    Ok(out)
}

/// Open what [`gcm_seal`] returned.
pub fn gcm_open(key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    require_fips()?;
    if sealed.len() < GCM_IV_LEN + GCM_TAG_LEN {
        return Err(Error::Op);
    }
    let (iv, rest) = sealed.split_at(GCM_IV_LEN);
    let (body, tag) = rest.split_at(rest.len() - GCM_TAG_LEN);
    let ctx = cipher_ctx(key, Some(iv), false)?;
    let mut out = Zeroizing::new(vec![0u8; body.len()]);
    update(&ctx, None, aad)?;
    update(&ctx, Some(out.as_mut_slice()), body)?;
    let mut tag: [u8; GCM_TAG_LEN] = tag.try_into().map_err(|_| Error::Op)?;
    // SAFETY: the tag is passed with its own length.
    let ret =
        unsafe { ffi::EVP_CIPHER_CTX_ctrl(ctx.get(), GCM_SET_TAG, GCM_TAG_LEN as c_int, tag.as_mut_ptr().cast()) };
    check(ret, Error::Op)?;
    // a wrong tag fails here, and `out` is dropped unread
    finish(&ctx)?;
    // SAFETY: the context is live and `p` is a terminated parameter array.
    approved(|p| unsafe { ffi::EVP_CIPHER_CTX_get_params(ctx.get(), p) })?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A refusal by the generator itself, at each of its two calls, gives no bytes.
    #[test]
    fn a_failed_generator_leaves_no_key() {
        assert_eq!(require_fips(), Ok(()), "the provider is needed to reach the generator");
        for (instantiate_bits, generate_bits) in [(512, DRBG_STRENGTH), (DRBG_STRENGTH, 512)] {
            let mut out = [0xaa; 32];
            assert_eq!(drbg_fill(&mut out, instantiate_bits, generate_bits), Err(Error::Op));
            assert_eq!(out, [0; 32]);
        }
        let mut out = [0; 32];
        assert_eq!(drbg_fill(&mut out, DRBG_STRENGTH, DRBG_STRENGTH), Ok(()));
        assert_ne!(out, [0; 32]);
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn the_digests_and_the_mac_give_the_published_answers() {
        assert_eq!(
            sha256(b"abc").unwrap().to_vec(),
            unhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert_eq!(
            sha512(b"abc").unwrap().to_vec(),
            unhex(
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                 2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
            )
        );
        // RFC 4231, test case 1
        assert_eq!(
            hmac_sha256(&[0x0b; 20], b"Hi There").unwrap().to_vec(),
            unhex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
        );
        // The same key and text give the same answer, another key another one.
        assert_eq!(hmac_sha256(&[7; 32], b"text"), hmac_sha256(&[7; 32], b"text"));
        assert_ne!(
            hmac_sha256(&[7; 32], b"text").unwrap(),
            hmac_sha256(&[8; 32], b"text").unwrap()
        );
        // RFC 4231, test case 2, has a key of 32 bits: under the 112 the module approves.
        let short = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert!(matches!(short, Err(Error::NotApproved | Error::Op)), "{short:?}");
    }

    #[test]
    fn a_p256_signature_is_checked_with_sha256() {
        // A key made for this test and thrown away; the point and the signature are all that
        // is left of it.
        let point = unhex(
            "04953ab3034211cdea18480ec37353e1a61494861488bebd05245d3c44e348b2d7\
             edf439c57c3fc8cdaf91f24e0713f567c20643e14a2d0a3e96259ed4ec742368",
        );
        let sig = unhex(
            "304502204e46ba69c665c64edfd74f84ecef7a328270857c1c54ae288c69de1a7c588509\
             022100c650ac7bff0ce5d9fb3968ee6a7a1a4c653f781f6484b89200b8843f82f231c7",
        );
        let msg = b"the desk checks this line";
        let key = ec_p256_public(&point).unwrap();
        assert_eq!(key.verify_ecdsa_sha256(msg, &sig), Ok(()));
        assert_eq!(
            key.verify_ecdsa_sha256(b"the desk checks this lime", &sig),
            Err(Error::Op)
        );
        let mut other = sig.clone();
        let last = other.len() - 1;
        other[last] ^= 1;
        assert_eq!(key.verify_ecdsa_sha256(msg, &other), Err(Error::Op));
        assert_eq!(key.verify_ecdsa_sha256(msg, &[]), Err(Error::Op));

        // Not on the curve, the compressed form, and a wrong first byte.
        let mut off = point.clone();
        off[64] ^= 1;
        assert_eq!(ec_p256_public(&off).map(|_| ()), Err(Error::Key));
        assert_eq!(ec_p256_public(&point[..33]).map(|_| ()), Err(Error::Key));
        let mut hybrid = point.clone();
        hybrid[0] = 0x06;
        assert_eq!(ec_p256_public(&hybrid).map(|_| ()), Err(Error::Key));
    }

    #[test]
    fn an_ed25519_public_key_verifies() {
        // RFC 8032, section 7.1, test 2: a message of one byte.
        let pk: [u8; ED25519_PK_LEN] = unhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
            .try_into()
            .unwrap();
        let sig = unhex(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
             085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        );
        let key = ed25519_public(&pk).unwrap();
        assert_eq!(key.verify(&[0x72], &sig), Ok(()));
        assert_eq!(key.verify(&[0x73], &sig), Err(Error::Op));
        assert_eq!(key.verify(&[0x72], &sig[..63]), Err(Error::Op));
    }
}
