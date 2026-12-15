# Tool image for ../run.sh: Charon and Aeneas extract the Rust planner to
# Lean, and Lean checks RefillProof.lean against it. Every input is pinned:
# the base image by digest; Debian packages by snapshot date and version
# (fetched over HTTP because the slim base has no CA bundle yet; apt checks
# the signed Release files); the Aeneas, rustup and elan downloads by version
# and SHA-256; the Rust and Lean toolchains by name; and the Lean dependencies
# by the revisions in the committed lake-manifest.json. Building and the
# image id are covered in ../../README.md.
FROM debian:bookworm-20261104-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc

ARG TARGETARCH
ARG DEBIAN_SNAPSHOT=20261110T120000Z
ARG AENEAS_RELEASE=nightly-2026.11.10-0d21a9e
ARG RUSTUP_VERSION=1.29.3
ARG ELAN_VERSION=4.2.4

ENV RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo \
    ELAN_HOME=/usr/local/elan \
    PATH=/usr/local/cargo/bin:/usr/local/elan/bin:/opt/aeneas:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

SHELL ["/bin/bash", "-euo", "pipefail", "-c"]

RUN rm -f /etc/apt/sources.list.d/debian.sources \
    && printf '%s\n' \
       "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT} bookworm main" \
       "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT} bookworm-updates main" \
       "deb [check-valid-until=no] http://snapshot.debian.org/archive/debian-security/${DEBIAN_SNAPSHOT} bookworm-security main" \
       > /etc/apt/sources.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
       build-essential=12.9 \
       ca-certificates=20250419~deb12u2 \
       curl=7.88.1-10+deb12u15 \
       git=1:2.39.5-0+deb12u3 \
       libffi-dev=3.4.4-1 \
       libgmp-dev=2:6.2.1+dfsg1-1.1 \
       libssl-dev=3.0.22-1~deb12u2 \
       pkg-config=1.8.1-1 \
    && rm -rf /var/lib/apt/lists/*

# Charon and Aeneas: the upstream release binaries for Aeneas commit 0d21a9e.
RUN case "$TARGETARCH" in \
      arm64) asset=aeneas-linux-aarch64.tar.gz; sum=1204400d55433074336da89c29be34e2c85af80f6e91e4a267ab24889700a002 ;; \
      amd64) asset=aeneas-linux-x86_64.tar.gz;  sum=9f9bf5fd5270cb834074072b2468ae90a4c5a6d503c762293a419a928c2df59b ;; \
      *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac \
    && curl -fsSLo /tmp/aeneas.tar.gz "https://github.com/AeneasVerif/aeneas/releases/download/${AENEAS_RELEASE}/${asset}" \
    && echo "${sum}  /tmp/aeneas.tar.gz" | sha256sum -c - \
    && mkdir /opt/aeneas && tar -xzf /tmp/aeneas.tar.gz -C /opt/aeneas \
    && rm /tmp/aeneas.tar.gz

# Charon drives the pinned nightly's rustc; the stable toolchain is the default.
RUN case "$TARGETARCH" in \
      arm64) triple=aarch64-unknown-linux-gnu; sum=9f608c142e0e38a78957d0661ba1dfaf0b6fb37184cfaa4b9a0aa57af6184282 ;; \
      amd64) triple=x86_64-unknown-linux-gnu;  sum=b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55 ;; \
    esac \
    && curl -fsSLo /tmp/rustup-init "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/${triple}/rustup-init" \
    && echo "${sum}  /tmp/rustup-init" | sha256sum -c - \
    && chmod +x /tmp/rustup-init \
    && /tmp/rustup-init -y --no-modify-path --profile minimal --default-toolchain 1.97.1 \
    && rm /tmp/rustup-init \
    && rustup toolchain install nightly-2026-09-17 --profile minimal --component rustc-dev,rust-src,llvm-tools \
    && charon --help >/dev/null && aeneas -help >/dev/null

COPY lean-toolchain /opt/lean-template/lean-toolchain
RUN case "$TARGETARCH" in \
      arm64) triple=aarch64-unknown-linux-gnu; sum=05febd124d84ebf994b2e7479922a5650b1e950c17ae3bd1ddd776b65bb72bf9 ;; \
      amd64) triple=x86_64-unknown-linux-gnu;  sum=42b94d4244e8353142c456ec0e4ca6528fd898a6c604d4059f494e706e431f63 ;; \
    esac \
    && curl -fsSLo /tmp/elan.tar.gz "https://github.com/leanprover/elan/releases/download/v${ELAN_VERSION}/elan-${triple}.tar.gz" \
    && echo "${sum}  /tmp/elan.tar.gz" | sha256sum -c - \
    && tar -xzf /tmp/elan.tar.gz -C /tmp \
    && /tmp/elan-init -y --no-modify-path --default-toolchain "$(cat /opt/lean-template/lean-toolchain)" \
    && rm /tmp/elan.tar.gz /tmp/elan-init \
    && test "$(cat /opt/lean-template/lean-toolchain)" = "$(cat /opt/aeneas/backends/lean/lean-toolchain)"

# The Lean project run.sh copies: Aeneas's Lean library and its dependencies,
# at the revisions lake-manifest.json fixes (no `lake update`).
COPY lakefile.lean lake-manifest.json /opt/lean-template/
RUN cd /opt/lean-template \
    && lake exe cache get \
    && lake build Aeneas \
    && rm -rf /root/.cache

WORKDIR /workspace
CMD ["/bin/bash"]
