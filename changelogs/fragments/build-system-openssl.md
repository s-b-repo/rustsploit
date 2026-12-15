# Faster builds: system OpenSSL by default, vendored only for releases

Dev and CI builds now link the system OpenSSL (`libssl-dev`, already a
documented build dependency and already installed by CI) instead of compiling
OpenSSL from source via `openssl-src` on every clean build. Measured in
isolation: `openssl-sys` vendored took 83s from clean vs 2.6s system-linked,
and each feature/profile fingerprint (debug, release, `--all-features`,
tests) paid that C build separately. The from-source build is unchanged and
opt-in via `--features vendored-openssl`; the release workflow enables it on
every leg so shipped binaries remain statically linked and self-contained
(including the cross/macOS legs with no usable target system libssl).
