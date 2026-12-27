pub(crate) mod obfuscator_engine;
pub(crate) mod payload_engine;
pub(crate) mod rdp;

// Vendored native libraries — maintained in-tree replacements for unmaintained crates.
pub(crate) mod async_tls;
pub(crate) mod hex;
pub(crate) mod url_encoding;

// Shared low-level FFI helpers (raw sockets, ...).
pub(crate) mod network;

// Protocol I/O primitives (fd isolation, errno).
pub(crate) mod io;

// Shared raw-packet DoS infrastructure (FastRng, Internet checksum).
pub(crate) mod dos_utils;

// Shared IPv4 header construction for the raw-packet DoS modules.
pub(crate) mod ip_packet;

// Raw-mode terminal primitives for the shell arrow-key picker.
pub(crate) mod termios;
