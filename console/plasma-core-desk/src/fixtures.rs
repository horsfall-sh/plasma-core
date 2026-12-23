// SPDX-License-Identifier: AGPL-3.0-only

//! Test fixtures. Device lists signed with SSH keys, and passkey answers signed with P-256
//! keys, all made for these tests with `ssh-keygen` and `openssl` and thrown away: only the
//! public halves are here. Nothing in this file is a key of any deployment.
//!
//! The lists: 6 and 7 name `mac` and `phone`; 7B has the number 7 and names `mac` alone; 8
//! names `mac` alone. A passkey answer is what a browser gives after
//! `navigator.credentials.get()`, for the origin and the challenge named here.

use std::path::{Path, PathBuf};

pub const ORIGIN: &str = r#"https://console.test"#;
pub const RP_ID: &str = r#"console.test"#;

/// The challenges the answers below were made for, in hex.
pub const CHALLENGES: [&str; 5] = [
    "fab54cbbf0c1690d94e17148ec52c54e784912f6394a9ef1e77e320b4c096be3",
    "34eaba9cbcd3ed7f59efacf96a01c9c07e136718c6a32abc1f87362c388b1618",
    "0eeadce0d234cd6d14a51487e02b4fe45e53c67f408aed908a923349a015558f",
    "6e5eb868204d631904c7048304e636d851efa1e16ae6b9e57664bf611c500926",
    "5beeb602e0194608c00ea0be275172bc7362e42cc3beb597f9d2d4261aa17b15",
];

/// The signing key the desk of these tests is installed with.
pub const SIGNER_ED: &str =
    r#"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKkphlcuUanud9eY6pojWk2iLZZph/Hz2qImUVRoXxo9 test-ed"#;
/// A second signing key, of the other accepted kind.
pub const SIGNER_EC: &str = r#"ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBHxbOAtNcCt+SZC7uJFUTUXWLYfAZMh1Yb6Hxg4LaG+2U5n0JgxL7DiXYpE9qeBtLkRdy6FdJF591etS6JqH92k= test-ec"#;
/// A key of a kind the desk does not take.
pub const SIGNER_RSA: &str = r#"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCdhiyyol4T0xBRPD9UhZ0esOiQXJ2FlpwZej7KpNcLzzUFJQQnJVAJw/OaHpWPwuBWuvlw4BIuJZfg/shCl5yVKR9s/7E8N7jZAsjLa+kuakNOZsFHvNotZG2elpc1oNZKhYGpq4+wZE+mMw2BpQ9hxdaL0emWwGOIb4GXC8+BX5NRSnbkLBQPg2SNi0Mhfy5UGMiLyDmw9yaZFU8oxv6YwQHYv6nb4WAO/vK480RFtfZ/Og9a5BRt8Ntlst7h2K1E+pGOrwRlc1q3Qof1RAxvXph3brIRzNOx3/ONGu45vB0uP4GnLWwkkaSCXRaBRBYbj1Uu7i357RtO4N+p4cpZ test-rsa"#;

pub const MAC_ID: &str = r#"yBfOfSUtGgxdosAeHB3VMQSpj0I"#;
pub const MAC_KEY: &str = r#"BNemQPdOg90ly70cu7tzNYC5oTFDap2dDngD9OYf2LpECok51vJ8bkVGfqWMtphhua02QtlwcOlhEOxuUUy0rbw"#;
pub const PHONE_ID: &str = r#"Hu-32U0vKuJ02qVZMRIHN9fJgsE"#;
pub const PHONE_KEY: &str =
    r#"BLU-z_bOl64tgbcEGEBhE2wsxKuu96szCbK2oaClzeZVp3izRAzTiUfngK-HBhHZjU1xKpNn7qOgFt6SHk4lRyY"#;
pub const TABLET_ID: &str = r#"2YPHGU6fo4XcgSzdtlRQLO55_vw"#;
pub const TABLET_KEY: &str =
    r#"BADFntYGkTXHD5mFZXeIUnOFpHqtaGkmoSRoJ-wzZeU7omkYY-NyvuTYkxm5Y2jf9-mzmLdk8ra_82f0sR8LsF0"#;
/// `printf '%s' "es256 $MAC_ID $MAC_KEY" | sha256sum | cut -c1-24`, in groups of four.
pub const MAC_CODE: &str = r#"e957-235c-38df-ee61-b45c-571e"#;
pub const TABLET_CODE: &str = r#"0346-6b9a-3b50-7388-d58a-8702"#;
/// The tablet's public key as `getPublicKey()` gives it (DER), in URL base64.
pub const TABLET_SPKI: &str = r#"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAMWe1gaRNccPmYVld4hSc4Wkeq1oaSahJGgn7DNl5TuiaRhj43K-5NiTGbljaN_36bOYt2Tytr_zZ_SxHwuwXQ"#;

pub const LIST_6: &str = r#"plasma-core device list 1
number 6
signed 2026-12-20T19:00:00Z
ends 2027-01-19T19:00:00Z
device mac es256 yBfOfSUtGgxdosAeHB3VMQSpj0I BNemQPdOg90ly70cu7tzNYC5oTFDap2dDngD9OYf2LpECok51vJ8bkVGfqWMtphhua02QtlwcOlhEOxuUUy0rbw read 1
device phone es256 Hu-32U0vKuJ02qVZMRIHN9fJgsE BLU-z_bOl64tgbcEGEBhE2wsxKuu96szCbK2oaClzeZVp3izRAzTiUfngK-HBhHZjU1xKpNn7qOgFt6SHk4lRyY read 2
"#;
pub const LIST_6_SIG: &str = r#"-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgqSmGVy5Rqe5315jqmiNaTaItlm
mH8fPaoiZRVGhfGj0AAAAXcGxhc21hLWNvcmUtZGV2aWNlLWxpc3QAAAAAAAAABnNoYTUx
MgAAAFMAAAALc3NoLWVkMjU1MTkAAABAak/S6SJi/taQhoef28KCGacVIcz3cOJgocXq/0
EO7J+LVnPMRRgru3mC5K2s8lpOeo3s8RDCeWgE8lx134SKDA==
-----END SSH SIGNATURE-----
"#;
pub const LIST_7: &str = r#"plasma-core device list 1
number 7
signed 2026-12-23T19:00:00Z
ends 2027-01-22T19:00:00Z
device mac es256 yBfOfSUtGgxdosAeHB3VMQSpj0I BNemQPdOg90ly70cu7tzNYC5oTFDap2dDngD9OYf2LpECok51vJ8bkVGfqWMtphhua02QtlwcOlhEOxuUUy0rbw read 1
device phone es256 Hu-32U0vKuJ02qVZMRIHN9fJgsE BLU-z_bOl64tgbcEGEBhE2wsxKuu96szCbK2oaClzeZVp3izRAzTiUfngK-HBhHZjU1xKpNn7qOgFt6SHk4lRyY read 2
"#;
pub const LIST_7_SIG: &str = r#"-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgqSmGVy5Rqe5315jqmiNaTaItlm
mH8fPaoiZRVGhfGj0AAAAXcGxhc21hLWNvcmUtZGV2aWNlLWxpc3QAAAAAAAAABnNoYTUx
MgAAAFMAAAALc3NoLWVkMjU1MTkAAABA+evsQbbnuCWO9SE5wgmmbie8+IEuMSrNNjRVRv
ZuQInIVIiCA4C40CCKliKvPjH0CzdehHvY8n7dTLlJa4yoBw==
-----END SSH SIGNATURE-----
"#;
pub const LIST_7B: &str = r#"plasma-core device list 1
number 7
signed 2026-12-23T19:00:00Z
ends 2027-01-22T19:00:00Z
device mac es256 yBfOfSUtGgxdosAeHB3VMQSpj0I BNemQPdOg90ly70cu7tzNYC5oTFDap2dDngD9OYf2LpECok51vJ8bkVGfqWMtphhua02QtlwcOlhEOxuUUy0rbw read 1
"#;
pub const LIST_7B_SIG: &str = r#"-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgqSmGVy5Rqe5315jqmiNaTaItlm
mH8fPaoiZRVGhfGj0AAAAXcGxhc21hLWNvcmUtZGV2aWNlLWxpc3QAAAAAAAAABnNoYTUx
MgAAAFMAAAALc3NoLWVkMjU1MTkAAABANAej+U3yxXqakyyHvJJ9LtGCClM0c/4Kip7jH8
XxoX3f5VzV1BXpERWPUqzgmkuPxrYB386UCvt8mlZ+HD86AA==
-----END SSH SIGNATURE-----
"#;
pub const LIST_8: &str = r#"plasma-core device list 1
number 8
signed 2026-12-24T19:00:00Z
ends 2027-01-23T19:00:00Z
device mac es256 yBfOfSUtGgxdosAeHB3VMQSpj0I BNemQPdOg90ly70cu7tzNYC5oTFDap2dDngD9OYf2LpECok51vJ8bkVGfqWMtphhua02QtlwcOlhEOxuUUy0rbw read 1
"#;
pub const LIST_8_SIG: &str = r#"-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgqSmGVy5Rqe5315jqmiNaTaItlm
mH8fPaoiZRVGhfGj0AAAAXcGxhc21hLWNvcmUtZGV2aWNlLWxpc3QAAAAAAAAABnNoYTUx
MgAAAFMAAAALc3NoLWVkMjU1MTkAAABAebXUJwgEY+O/VHRUfHVWY+DW0QO2UVfqMgYv5o
fs00vdG6giq3/gAkM1oywIlyU/fCQaPu7kd2L76geS6C+8DA==
-----END SSH SIGNATURE-----
"#;
/// List 7 signed with the second key.
pub const LIST_7_SIG_EC: &str = r#"-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAGgAAAATZWNkc2Etc2hhMi1uaXN0cDI1NgAAAAhuaXN0cDI1NgAAAE
EEfFs4C01wK35JkLu4kVRNRdYth8BkyHVhvofGDgtob7ZTmfQmDEvsOJdikT2p4G0uRF3L
oV0kXn3V61Lomof3aQAAABdwbGFzbWEtY29yZS1kZXZpY2UtbGlzdAAAAAAAAAAGc2hhNT
EyAAAAZAAAABNlY2RzYS1zaGEyLW5pc3RwMjU2AAAASQAAACBw2wGQEDnaWGHPxm05zF2r
zck3RiVbgdknAJeXj3BjXgAAACEAg+jarvMZ87w/x3BZAS61UakDdkVTvk/giWyfZtBc1U
M=
-----END SSH SIGNATURE-----
"#;
/// List 7 signed with a key no desk was installed with.
pub const LIST_7_SIG_STRANGER: &str = r#"-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgvbDa8LluE7x+4NlPhHEVGlA1PZ
GXeSzNf2V59TMSpYEAAAAXcGxhc21hLWNvcmUtZGV2aWNlLWxpc3QAAAAAAAAABnNoYTUx
MgAAAFMAAAALc3NoLWVkMjU1MTkAAABA8+Vv0Kc5Pvrw5VGgNL0pDLAcS0SmVwOpuOXESZ
hUx6kbAsBRZP8FihH179ooTMNjIzmKxS6yprolbyxOHTA6Cw==
-----END SSH SIGNATURE-----
"#;
/// List 7's bytes signed with the installed key, for another purpose.
pub const LIST_7_SIG_OTHER_NAMESPACE: &str = r#"-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgqSmGVy5Rqe5315jqmiNaTaItlm
mH8fPaoiZRVGhfGj0AAAAEZmlsZQAAAAAAAAAGc2hhNTEyAAAAUwAAAAtzc2gtZWQyNTUx
OQAAAEDZOT9FDWMxc9dvOWeugYA0p+m889q2hd4mjRBpyWfZiEvhGeKQLgEmko620P225N
/YAWPsnezBLPjv9Oq4HhwA
-----END SSH SIGNATURE-----
"#;

/// One passkey answer, each field as the sign-in page posts it (URL base64).
#[derive(Clone, Copy, Debug)]
pub struct Answer {
    pub id: &'static str,
    pub auth: &'static str,
    pub client: &'static str,
    pub sig: &'static str,
}

/// The mac's good answers, for challenges 0, 1 and 2.
pub const MAC_OK_0: Answer = Answer {
    id: r#"yBfOfSUtGgxdosAeHB3VMQSpj0I"#,
    auth: r#"w8KuoMnv2ukRHq8FBUn-J6hExMQAIs__zkSNZvZ8_NIFAAAAAA"#,
    client: r#"eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiLXJWTXVfREJhUTJVNFhGSTdGTEZUbmhKRXZZNVNwN3g1MzR5QzB3SmEtTSIsIm9yaWdpbiI6Imh0dHBzOi8vY29uc29sZS50ZXN0IiwiY3Jvc3NPcmlnaW4iOmZhbHNlfQ"#,
    sig: r#"MEUCIG5Ui2C2lPpcxrFw1gvoshxtr9KQJpRyG7PRU2AOB4sNAiEA8VoF2LsxluH1N3_Eu1tTCncB3k8nbrqMjEwRSOLNqgI"#,
};
pub const MAC_OK_1: Answer = Answer {
    id: r#"yBfOfSUtGgxdosAeHB3VMQSpj0I"#,
    auth: r#"w8KuoMnv2ukRHq8FBUn-J6hExMQAIs__zkSNZvZ8_NIFAAAAAA"#,
    client: r#"eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiTk9xNm5MelQ3WDlaNzZ6NWFnSEp3SDRUWnhqR295cThINGMyTERpTEZoZyIsIm9yaWdpbiI6Imh0dHBzOi8vY29uc29sZS50ZXN0IiwiY3Jvc3NPcmlnaW4iOmZhbHNlfQ"#,
    sig: r#"MEUCIAM5GNMhbFKbNH8w9o_drpi-cV6Ca_pZlMHmLDCX7xkjAiEAv52BihQ9zfNiABVgzbKxu7R04xBVFIUvPEIlGdzuVXk"#,
};
pub const MAC_OK_2: Answer = Answer {
    id: r#"yBfOfSUtGgxdosAeHB3VMQSpj0I"#,
    auth: r#"w8KuoMnv2ukRHq8FBUn-J6hExMQAIs__zkSNZvZ8_NIFAAAAAA"#,
    client: r#"eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiRHVyYzROSTB6VzBVcFJTSDRDdFA1RjVUeG45QWl1MlFpcEl6U2FBVlZZOCIsIm9yaWdpbiI6Imh0dHBzOi8vY29uc29sZS50ZXN0IiwiY3Jvc3NPcmlnaW4iOmZhbHNlfQ"#,
    sig: r#"MEQCIBGiPG37negQy7w3fCVnGVgnDEBqJbWzLVNYahY-y8LdAiBNOG0VwHhChMaju7BSQhjocRlM9AS7JCLHs8rzp9k2PA"#,
};
/// The phone's good answers, for challenges 1 and 2.
pub const PHONE_OK_1: Answer = Answer {
    id: r#"Hu-32U0vKuJ02qVZMRIHN9fJgsE"#,
    auth: r#"w8KuoMnv2ukRHq8FBUn-J6hExMQAIs__zkSNZvZ8_NIFAAAAAA"#,
    client: r#"eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiTk9xNm5MelQ3WDlaNzZ6NWFnSEp3SDRUWnhqR295cThINGMyTERpTEZoZyIsIm9yaWdpbiI6Imh0dHBzOi8vY29uc29sZS50ZXN0IiwiY3Jvc3NPcmlnaW4iOmZhbHNlfQ"#,
    sig: r#"MEUCIHn8Bu3-ZJOtcZ4o93p10WE7InOhu9kj7sH46vJQ6PZrAiEA0P9DSn0en1xjHIZa1TkLwSKm9DIDCMVORDyiGTurja4"#,
};
pub const PHONE_OK_2: Answer = Answer {
    id: r#"Hu-32U0vKuJ02qVZMRIHN9fJgsE"#,
    auth: r#"w8KuoMnv2ukRHq8FBUn-J6hExMQAIs__zkSNZvZ8_NIFAAAAAA"#,
    client: r#"eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiRHVyYzROSTB6VzBVcFJTSDRDdFA1RjVUeG45QWl1MlFpcEl6U2FBVlZZOCIsIm9yaWdpbiI6Imh0dHBzOi8vY29uc29sZS50ZXN0IiwiY3Jvc3NPcmlnaW4iOmZhbHNlfQ"#,
    sig: r#"MEUCIAUFXoPedM8bRIKlw_9jBZfta7VcRmJuKuMxeWXT3J9GAiEAy35kRXp-exB4SIoQ4u9WRJ6YnE92HTKvv5uXsYc8mkQ"#,
};
/// Well signed by the mac for challenge 0, and each wrong in one thing.
pub const MAC_NO_UV: Answer = Answer {
    id: r#"yBfOfSUtGgxdosAeHB3VMQSpj0I"#,
    auth: r#"w8KuoMnv2ukRHq8FBUn-J6hExMQAIs__zkSNZvZ8_NIBAAAAAA"#,
    client: r#"eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiLXJWTXVfREJhUTJVNFhGSTdGTEZUbmhKRXZZNVNwN3g1MzR5QzB3SmEtTSIsIm9yaWdpbiI6Imh0dHBzOi8vY29uc29sZS50ZXN0IiwiY3Jvc3NPcmlnaW4iOmZhbHNlfQ"#,
    sig: r#"MEUCIH3QYI-RKWjLongyyDoGtCl3NiDhWRFVWsyXzVtP1nkXAiEA4Cn_5x8JhMC1XDvn55keMbJxl9zqWsOv2v-JAVjxjsY"#,
};
pub const MAC_NO_UP: Answer = Answer {
    id: r#"yBfOfSUtGgxdosAeHB3VMQSpj0I"#,
    auth: r#"w8KuoMnv2ukRHq8FBUn-J6hExMQAIs__zkSNZvZ8_NIEAAAAAA"#,
    client: r#"eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiLXJWTXVfREJhUTJVNFhGSTdGTEZUbmhKRXZZNVNwN3g1MzR5QzB3SmEtTSIsIm9yaWdpbiI6Imh0dHBzOi8vY29uc29sZS50ZXN0IiwiY3Jvc3NPcmlnaW4iOmZhbHNlfQ"#,
    sig: r#"MEUCIQDV6Ob097xWNbZjVsRNCj484vA2hKhOeHhwemu4ulWaOAIget_FgxsWTiWe2PvnwgmFDyw3WaiT9yQ8UvVjD6uR3TI"#,
};
pub const MAC_OTHER_ORIGIN: Answer = Answer {
    id: r#"yBfOfSUtGgxdosAeHB3VMQSpj0I"#,
    auth: r#"w8KuoMnv2ukRHq8FBUn-J6hExMQAIs__zkSNZvZ8_NIFAAAAAA"#,
    client: r#"eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiLXJWTXVfREJhUTJVNFhGSTdGTEZUbmhKRXZZNVNwN3g1MzR5QzB3SmEtTSIsIm9yaWdpbiI6Imh0dHBzOi8vY29uc29sZS50ZXN0LmV2aWwuZXhhbXBsZSIsImNyb3NzT3JpZ2luIjpmYWxzZX0"#,
    sig: r#"MEQCIBsBStFy1T09LLbn2aJkflfH1F8z-RjqDgDKGhzBuMSyAiBkibX9llB80wzXkQriE2Dw-1iIYTA8Hg2kT4Fcq9apMQ"#,
};
pub const MAC_CREATE_TYPE: Answer = Answer {
    id: r#"yBfOfSUtGgxdosAeHB3VMQSpj0I"#,
    auth: r#"w8KuoMnv2ukRHq8FBUn-J6hExMQAIs__zkSNZvZ8_NIFAAAAAA"#,
    client: r#"eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiLXJWTXVfREJhUTJVNFhGSTdGTEZUbmhKRXZZNVNwN3g1MzR5QzB3SmEtTSIsIm9yaWdpbiI6Imh0dHBzOi8vY29uc29sZS50ZXN0IiwiY3Jvc3NPcmlnaW4iOmZhbHNlfQ"#,
    sig: r#"MEUCIQCuZOcqy_XcxMS4Tc2uzt1OL3lYvKUNLa3qWdnCLpjOkgIgWSFFs0OwpxST11OyK2aPunPXxTlAO8mjfvn2pfF0DKU"#,
};
pub const MAC_OTHER_RP: Answer = Answer {
    id: r#"yBfOfSUtGgxdosAeHB3VMQSpj0I"#,
    auth: r#"ZdwxfsVTk_Gfj9foRk5fmnySckGPvfYt-ZlbtlIGE3cFAAAAAA"#,
    client: r#"eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiLXJWTXVfREJhUTJVNFhGSTdGTEZUbmhKRXZZNVNwN3g1MzR5QzB3SmEtTSIsIm9yaWdpbiI6Imh0dHBzOi8vY29uc29sZS50ZXN0IiwiY3Jvc3NPcmlnaW4iOmZhbHNlfQ"#,
    sig: r#"MEQCIGBbC5sZlVOtBTPQbknF-ntEU6LqbKdTjYRlTyPLk5oSAiB9nTyc8ofTeUraDWHcnOqEqevEVTcVJxmUNzvpSv2nZw"#,
};
pub const MAC_CROSS_ORIGIN: Answer = Answer {
    id: r#"yBfOfSUtGgxdosAeHB3VMQSpj0I"#,
    auth: r#"w8KuoMnv2ukRHq8FBUn-J6hExMQAIs__zkSNZvZ8_NIFAAAAAA"#,
    client: r#"eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiLXJWTXVfREJhUTJVNFhGSTdGTEZUbmhKRXZZNVNwN3g1MzR5QzB3SmEtTSIsIm9yaWdpbiI6Imh0dHBzOi8vY29uc29sZS50ZXN0IiwiY3Jvc3NPcmlnaW4iOnRydWV9"#,
    sig: r#"MEUCIQD3KtSiJdSKl4L9BXofNhfR0iQrYmmLSDHVxBZ2LiSWUgIgNLVWwMkCtNK3tOW6IxK_xx-kPLofu9BjoRI_RULbeA0"#,
};
/// The mac's credential id, signed with the phone's key.
pub const MAC_BY_PHONE_KEY: Answer = Answer {
    id: r#"yBfOfSUtGgxdosAeHB3VMQSpj0I"#,
    auth: r#"w8KuoMnv2ukRHq8FBUn-J6hExMQAIs__zkSNZvZ8_NIFAAAAAA"#,
    client: r#"eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiLXJWTXVfREJhUTJVNFhGSTdGTEZUbmhKRXZZNVNwN3g1MzR5QzB3SmEtTSIsIm9yaWdpbiI6Imh0dHBzOi8vY29uc29sZS50ZXN0IiwiY3Jvc3NPcmlnaW4iOmZhbHNlfQ"#,
    sig: r#"MEYCIQDXyaDF8dxvwnZvtLtWUDIMjGWw6EAr-3-_-w5Ma2ouSwIhAOA9XlG5b6cLGFarAfH4jM1hin3ruYQEbcmIJT8C7w8Q"#,
};
/// A good answer by a key that is on no list.
pub const TABLET_OK_0: Answer = Answer {
    id: r#"2YPHGU6fo4XcgSzdtlRQLO55_vw"#,
    auth: r#"w8KuoMnv2ukRHq8FBUn-J6hExMQAIs__zkSNZvZ8_NIFAAAAAA"#,
    client: r#"eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiLXJWTXVfREJhUTJVNFhGSTdGTEZUbmhKRXZZNVNwN3g1MzR5QzB3SmEtTSIsIm9yaWdpbiI6Imh0dHBzOi8vY29uc29sZS50ZXN0IiwiY3Jvc3NPcmlnaW4iOmZhbHNlfQ"#,
    sig: r#"MEUCIQCWlkHBodMOUiE78ZCtHFaotwMP1J67rA_7wnsZyxuDzgIgX-6bSJ8CobNJQClglLzjPKoz-Sziqn0aNEdq3NqNj2c"#,
};
/// The same key, for challenge 3, saying that it is a synced passkey (backup flags set).
pub const TABLET_SYNCED_3: Answer = Answer {
    id: r#"2YPHGU6fo4XcgSzdtlRQLO55_vw"#,
    auth: r#"w8KuoMnv2ukRHq8FBUn-J6hExMQAIs__zkSNZvZ8_NIdAAAAAA"#,
    client: r#"eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiYmw2NGFDQk5ZeGtFeHdTREJPWTIyRkh2b2VGcTVybmxkbVNfWVJ4UUNTWSIsIm9yaWdpbiI6Imh0dHBzOi8vY29uc29sZS50ZXN0IiwiY3Jvc3NPcmlnaW4iOmZhbHNlfQ"#,
    sig: r#"MEUCIQCtQYnpWKASAg2vmjzkKM93cWA2PjbjqORcMOzsWmwSwwIgQTFNnvBxh8mwGzTYNgDyZL02CbrLxy67w_eBJ405gZI"#,
};

/// A new, empty folder for one test.
pub fn folder(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("plasma-core-desk-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("a folder for the test");
    dir
}

/// Put a list and its signature into the list's folder, as a new mount of it would.
pub fn put_list(dir: &Path, list: &str, sig: &str) {
    std::fs::write(dir.join(crate::list::LIST_FILE), list).expect("the list is written");
    std::fs::write(dir.join(crate::list::SIG_FILE), sig).expect("the signature is written");
}
