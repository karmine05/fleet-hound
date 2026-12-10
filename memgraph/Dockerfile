# Memgraph 3.14.0 (newest release on 2026-10-27), pinned by digest, with the
# Python packages its MAGE query modules use patched where upstream lags.
# The engine is unchanged, so the existing memgraph-data volume stays valid.
# Drop a pin below once a Memgraph release ships that version or newer.
FROM memgraph/memgraph:3.14.0@sha256:a732421217951066e42f5749111bc3d0c7b51b12c756be04850d4dafa84cc05e

# Ubuntu 24.04 point-release security updates the pinned base predates:
# apt hard-link RCE (CVE-2026-109518), brotli OOB write (CVE-2026-111497),
# glibc OUTPUT_CHARSET (CVE-2026-136270). Same patch path Ubuntu ships to
# live hosts; engine and data format untouched. Drop this layer once a
# Memgraph release ships a base that already carries the fixes.
USER root
RUN export DEBIAN_FRONTEND=noninteractive \
 && apt-get update \
 && apt-get -y upgrade \
 && rm -rf /var/lib/apt/lists/*
USER memgraph

# certifi 2026.7.22 trusts emSign roots whose intermediate CA keys were
# compromised (GHSA-6q48-6c7w-9gw2, CRITICAL). 2026.10.23 matches the webviz
# lock. --break-system-packages: Ubuntu 24.04 (PEP 668) refuses --user
# installs without it; this touches only the memgraph user's site-packages.
# Hash-pinned (wheel + sdist from PyPI) so a swapped artifact fails the build.
RUN printf '%s\n' 'certifi==2026.10.23 --hash=sha256:e9b54de76e530bb6cf0ccd036787103acb58fd42ba930ea8bf948ddbaa2f61d1 --hash=sha256:a9895e6e2758b371e0545e321a3a8fd1fcfd9829ada8824a936dfb16aaaf36cd' > /tmp/req.txt \
 && python3 -m pip install --user --no-cache-dir --no-deps --break-system-packages \
        --require-hashes -r /tmp/req.txt \
 && rm /tmp/req.txt \
 && python3 -c "import certifi; assert certifi.__version__ == '2026.10.23', certifi.__version__"

# pyasn1 0.6.4 carries four HIGH DoS CVEs (CVE-2026-119194..119197: hash
# collisions, quadratic processing, bit-string and REAL decoding). 0.6.5 is
# the fix; same hash-pinned --user pattern as certifi above.
RUN printf '%s\n' 'pyasn1==0.6.5 --hash=sha256:4017b0fce125096b8573b39c989fdb1a4b19cf761e683398184550fea0e66587 --hash=sha256:6b11616a6bcf3a40e635f082bb232fa57b5e0dd7f517bd7ddd69ec3794508a47' > /tmp/req.txt \
 && python3 -m pip install --user --no-cache-dir --no-deps --break-system-packages --upgrade \
        --require-hashes -r /tmp/req.txt \
 && rm /tmp/req.txt \
 && python3 -c "import pyasn1; assert pyasn1.__version__ == '0.6.5', pyasn1.__version__"
