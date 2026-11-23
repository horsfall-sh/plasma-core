# The console image: the read-only proxy and the files the browser runs.
#
#   docker build -f console/deploy/Dockerfile -t 192.0.2.10:5000/plasma-core/console:0.1.0 .
#
# Build it on a node (the platform rule: not in an agent pod -- two agent pods were OOMKilled on
# 2026-11-11 building this workspace at a 4Gi limit), record the pushed digest, and pin the
# Deployment to it. Base images are pinned by version; the build log records the digests they
# resolved to, which is what makes a rebuild comparable.
#
# The Rust image is pinned to its patch release, not to `1.96`: that tag moves to every 1.96.x,
# and the toolchain is what compiles verify.wasm, the code the browser trusts to check the ledger.
# console/build.sh prints the rustc it used and the wasm's sha256, so two builds can be compared
# from their logs. The tag still moves when the Debian base under it is rebuilt; the build log
# records the digest it resolved, and pinning that digest here is the next step if rebuilds must
# match byte for byte. Move this pin on purpose, together with the toolchain the agents test with.
#
# Nothing in the image is a default -- the manifest states its `command`. In particular the
# console's own default listen address is 127.0.0.1:8088, which inside a pod means nothing can
# reach it, so `30-console.yaml` passes 0.0.0.0 explicitly.
FROM rust:1.96.0-bookworm AS build
WORKDIR /src
COPY . .
# python3 is for the zero-import assertion in console/build.sh, not for the build itself. It is a
# builder-stage dependency and reaches no further than this stage.
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 \
 && rm -rf /var/lib/apt/lists/*
RUN rustup target add wasm32-unknown-unknown
RUN cargo build --release --locked -p plasma-core-console
# The browser verifier, built by the script that owns its flags rather than by a copy of them
# here: -C opt-level=z -C strip=symbols, and an assertion that the module has NO import section
# (an import would need a host to satisfy it, and the page must be able to run it with no
# environment at all). CARGO_LOCKED makes the script's build honour the lockfile like the one
# above. The script writes console/web/verify.wasm, which is why web/ is copied after it runs.
RUN CARGO_LOCKED=1 ./console/build.sh

FROM debian:bookworm-slim
# No package manager cache, no network tools. A shell and coreutils stay, because the identity
# Job in `identity.sh` runs three commands in this image and reads /dev/urandom through them.
RUN rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/plasma-core-console /usr/local/bin/plasma-core-console
# index.html, app.js, style.css and the built verify.wasm. The console serves an exact allowlist
# of these four paths and nothing else, so the directory is the whole web surface.
COPY --from=build /src/console/web /opt/plasma-core-console/web
# Runs as 65532 with a read-only root filesystem. The console writes nothing: its state is the
# bus's, its identity is a mounted Secret, and its pins are a mounted ConfigMap.
USER 65532:65532
