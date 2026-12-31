# Build both CPython modules from the same reviewed source on an amd64 runner.
# The arm64 interpreter is unpacked separately and runs under QEMU without binfmt.
FROM debian:13-slim
RUN dpkg --add-architecture arm64 && apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        git openssl python3-dev gcc libc6-dev gcc-aarch64-linux-gnu libc6-dev-arm64-cross qemu-user && \
    cd /tmp && apt-get download python3.13-minimal:arm64 libpython3.13-minimal:arm64 \
        libpython3.13-dev:arm64 libc6:arm64 libexpat1:arm64 zlib1g:arm64 && \
    for package in ./*.deb; do dpkg-deb -x "$package" /opt/arm64 || exit 1; done && \
    ln -s usr/lib /opt/arm64/lib && rm -rf /tmp/*.deb /var/lib/apt/lists/*
WORKDIR /src
ENTRYPOINT ["python3", "-B", "-m", "tools.build_release", "--cross-root", "/opt/arm64", "/out/product"]
