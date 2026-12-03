FROM mcr.microsoft.com/devcontainers/javascript-node:26-trixie

USER root
ARG LLVM_VERSION=22

# Use a dedicated signing key for the LLVM APT repository.
RUN curl -fsSL -o /etc/apt/keyrings/llvm.asc https://apt.llvm.org/llvm-snapshot.gpg.key \
    && chmod 0644 /etc/apt/keyrings/llvm.asc \
    && printf 'deb [signed-by=/etc/apt/keyrings/llvm.asc] https://apt.llvm.org/trixie/ llvm-toolchain-trixie-%s main\n' "$LLVM_VERSION" \
        > /etc/apt/sources.list.d/llvm.list \
    && apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        build-essential \
        clang-${LLVM_VERSION} \
        clangd-${LLVM_VERSION} \
        libc++-${LLVM_VERSION}-dev \
        libclang-rt-${LLVM_VERSION}-dev \
        libunwind-${LLVM_VERSION}-dev \
        lld-${LLVM_VERSION} \
        lldb-${LLVM_VERSION} \
        llvm-${LLVM_VERSION} \
        python3 \
        python3-setuptools \
        tcl8.6 \
    && ln -sf /usr/bin/tclsh8.6 /usr/local/bin/tclsh \
    && rm -rf /var/lib/apt/lists/*

ENV PATH="/usr/lib/llvm-${LLVM_VERSION}/bin:${PATH}" \
    CC=clang \
    CXX=clang++ \
    AR=llvm-ar

# Bazelisk selects the version in the repository's .bazelversion.
RUN npm install -g @bazel/bazelisk rust-just
