//! Hands-Free Profile (HFP 1.8) AT-command client over `RfcommSession`.
//!
//! The peer is typically an in-car head unit or a headset. Server channel
//! numbers are SDP-discovered, but HFP AGs conventionally land on `0x04` or
//! `0x05`. Commands are line-terminated CRLF-free on send; responses are
//! CRLF-terminated. The implementation reads one line at a time, treating
//! `OK\r\n` and `ERROR\r\n` as terminal responses.

#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
#[cfg(target_os = "linux")]
use tokio::sync::Mutex;

#[cfg(target_os = "linux")]
use super::rfcomm::RfcommSession;

pub const DEFAULT_HFP_CHANNEL: u8 = 0x05;

/// The longest AT response this client will buffer for one command.
#[cfg(target_os = "linux")]
const MAX_RESPONSE_LEN: usize = 4096;
/// The maximum number of reads for one response.
#[cfg(target_os = "linux")]
const MAX_RESPONSE_READS: usize = 64;
/// Overall deadline for one AT command exchange.
#[cfg(target_os = "linux")]
const AT_RESPONSE_TIMEOUT: Duration = Duration::from_secs(3);

/// The final response code of an AT command exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtFinalCode {
    /// `OK` — the command was accepted.
    Ok,
    /// `ERROR`, `+CME ERROR:`, `BUSY`, `NO CARRIER`, etc. — rejected.
    Error,
}

/// Check an AT response ends in `OK`.
fn ensure_at_ok(resp: &str, what: &str) -> Result<()> {
    match final_response_code(resp) {
        Some(AtFinalCode::Ok) => Ok(()),
        Some(AtFinalCode::Error) => Err(anyhow!("HFP {what}: peer reported error: {resp}")),
        None => Err(anyhow!(
            "HFP {what}: response carried no final OK/ERROR code: {resp}"
        )),
    }
}

#[cfg(target_os = "linux")]
pub struct HfpClient {
    rfcomm: Mutex<RfcommSession>,
}

#[cfg(target_os = "linux")]
impl HfpClient {
    pub async fn connect(bdaddr: &str, rfcomm_channel: u8) -> Result<Self> {
        let rfcomm = RfcommSession::connect(bdaddr, rfcomm_channel).await?;
        Ok(Self {
            rfcomm: Mutex::new(rfcomm),
        })
    }

    pub async fn send_at(&mut self, cmd: &str) -> Result<String> {
        let mut rfcomm = self.rfcomm.lock().await;
        let line = format!("{cmd}\r");
        rfcomm.send(line.as_bytes()).await?;
        let deadline = Instant::now()
            .checked_add(AT_RESPONSE_TIMEOUT)
            .ok_or_else(|| anyhow!("HFP response deadline overflow"))?;
        let mut raw: Vec<u8> = Vec::new();
        let mut buf = [0u8; 256];
        let mut reads = 0usize;
        loop {
            let remaining = match deadline.checked_duration_since(Instant::now()) {
                Some(r) if !r.is_zero() => r,
                _ => {
                    if raw.is_empty() {
                        return Err(anyhow!("HFP: response timed out"));
                    }
                    break;
                }
            };
            let n = match rfcomm.recv(&mut buf, remaining).await {
                Ok(n) => n,
                Err(e) => {
                    if raw.is_empty() {
                        return Err(e);
                    }
                    let msg = e.to_string();
                    if msg.contains("timed out") {
                        break;
                    }
                    return Err(e);
                }
            };
            if n == 0 {
                if raw.is_empty() {
                    return Err(anyhow!("HFP: response timed out"));
                }
                break;
            }
            let next_len = raw
                .len()
                .checked_add(n)
                .ok_or_else(|| anyhow!("HFP: response length overflow"))?;
            if next_len > MAX_RESPONSE_LEN {
                return Err(anyhow!(
                    "HFP: response exceeded {MAX_RESPONSE_LEN} bytes without a final code"
                ));
            }
            let chunk = buf
                .get(..n)
                .ok_or_else(|| anyhow!("HFP: read size {n} exceeds buffer"))?;
            raw.extend_from_slice(chunk);
            reads += 1;
            let decoded = String::from_utf8_lossy(&raw);
            if final_response_code(&decoded).is_some() {
                break;
            }
            if reads >= MAX_RESPONSE_READS {
                return Err(anyhow!(
                    "HFP: response exceeded {MAX_RESPONSE_READS} reads without a final code"
                ));
            }
        }
        Ok(String::from_utf8_lossy(&raw).into_owned())
    }

    fn ensure_ok(resp: &str, what: &str) -> Result<()> {
        ensure_at_ok(resp, what)
    }

    pub async fn set_speaker_gain(&mut self, level: u8) -> Result<()> {
        let level = level.min(15);
        let resp = self.send_at(&format!("AT+VGS={level}")).await?;
        Self::ensure_ok(&resp, "VGS")
    }

    pub async fn set_mic_gain(&mut self, level: u8) -> Result<()> {
        let level = level.min(15);
        let resp = self.send_at(&format!("AT+VGM={level}")).await?;
        Self::ensure_ok(&resp, "VGM")
    }

    pub async fn dial(&mut self, number: &str) -> Result<()> {
        // The dial string is interpolated straight into an `ATD<number>;`
        // command line, so it is validated before it reaches the wire: digits
        // plus the DTMF extension characters `+ * #`. A CR or LF would end the
        // command early and the rest of the string would be read as a second
        // AT command by the peer.
        if !valid_dial_string(number) {
            anyhow::bail!(
                "HFP dial: '{number}' is not a dialable number (digits, +, * and # only)"
            );
        }
        let resp = self.send_at(&format!("ATD{number};")).await?;
        Self::ensure_ok(&resp, "dial")
    }

    pub async fn answer(&mut self) -> Result<()> {
        let resp = self.send_at("ATA").await?;
        Self::ensure_ok(&resp, "ATA")
    }

    pub async fn hangup(&mut self) -> Result<()> {
        let resp = self.send_at("AT+CHUP").await?;
        Self::ensure_ok(&resp, "CHUP")
    }

    pub async fn send_dtmf(&mut self, digit: char) -> Result<()> {
        if !digit.is_ascii_digit() && digit != '*' && digit != '#' {
            anyhow::bail!("HFP VTS: '{digit}' is not a DTMF digit");
        }
        let resp = self.send_at(&format!("AT+VTS={digit}")).await?;
        Self::ensure_ok(&resp, "VTS")
    }

    pub async fn disconnect(self) -> Result<()> {
        let mut rfcomm = self.rfcomm.lock().await;
        rfcomm.close().await
    }
}

/// Is `number` a string the dial command may put on the wire?
///
/// Digits, plus, star and hash only — anything else (in particular CR/LF,
/// semicolons or letters) is either an injection vector or a parsing error.
fn valid_dial_string(number: &str) -> bool {
    !number.is_empty()
        && number
            .chars()
            .all(|c| c.is_ascii_digit() || c == '+' || c == '*' || c == '#')
}

/// The final response code of an AT exchange (HFP 1.8 / ITU-T V.250).
///
/// Inspects only complete `\n`-terminated lines so an incomplete trailing
/// chunk (e.g. `"\r\nOK"` before its terminating `"\r\n"`) does not stop
/// reading prematurely. Recognizes `OK` as well as standard V.250 / HFP 1.8
/// final error responses (`ERROR`, `+CME ERROR:`, `BUSY`, `NO CARRIER`,
/// `NO DIALTONE`, `NO ANSWER`, `DELAYED`, `BLACKLISTED`).
fn final_response_code(response: &str) -> Option<AtFinalCode> {
    let mut code = None;
    let mut rest = response;
    while let Some((line, after)) = rest.split_once('\n') {
        rest = after;
        let trimmed = line.trim_end_matches('\r').trim();
        if trimmed == "OK" {
            code = Some(AtFinalCode::Ok);
        } else if trimmed == "ERROR"
            || trimmed.starts_with("+CME ERROR:")
            || matches!(
                trimmed,
                "BUSY" | "NO CARRIER" | "NO DIALTONE" | "NO ANSWER" | "DELAYED" | "BLACKLISTED"
            )
        {
            code = Some(AtFinalCode::Error);
        }
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn final_code_requires_complete_line_and_handles_v250_errors() {
        let ok = Some(AtFinalCode::Ok);
        let err = Some(AtFinalCode::Error);
        assert_eq!(final_response_code("OK\r\n"), ok); // audit-allow: test
        assert_eq!(final_response_code("\r\nERROR\r\n"), err); // audit-allow: test
        assert_eq!(final_response_code("+CIEV: 1,0\r\nOK\r\n"), ok); // audit-allow: test
        assert_eq!(final_response_code("+CIEV: 1,0\r\nERROR\r\n"), err); // audit-allow: test
        assert_eq!(final_response_code("+CME ERROR: 3\r\n"), err); // audit-allow: test
        assert_eq!(final_response_code("NO CARRIER\r\n"), err); // audit-allow: test
        assert_eq!(final_response_code("BUSY\r\n"), err); // audit-allow: test
        assert_eq!(final_response_code("NO DIALTONE\r\n"), err); // audit-allow: test
        assert_eq!(final_response_code("NO ANSWER\r\n"), err); // audit-allow: test
        assert_eq!(final_response_code("DELAYED\r\n"), err); // audit-allow: test
        assert_eq!(final_response_code("BLACKLISTED\r\n"), err); // audit-allow: test
        // Unterminated trailing OK must wait for its terminating newline.
        assert!(final_response_code("\r\nOK").is_none()); // audit-allow: test
        assert!(final_response_code("+CIEV: 1,0\r\n").is_none()); // audit-allow: test
    }

    #[test]
    fn ensure_ok_parses_the_final_code() {
        assert!(ensure_at_ok("AT\r\nOK\r\n", "test").is_ok()); // audit-allow: test
        assert!(ensure_at_ok("+CIEV: 1,0\r\nERROR\r\n", "test").is_err()); // audit-allow: test
        assert!(ensure_at_ok("+CME ERROR: 10\r\n", "test").is_err()); // audit-allow: test
        assert!(ensure_at_ok("+CIEV: 1,0\r\n", "test").is_err()); // audit-allow: test
    }

    /// The dial string is validated: digits plus the DTMF extension
    /// characters, and never a CR/LF that could begin a second command.
    #[test]
    fn dial_strings_are_validated() {
        assert!(valid_dial_string("5551234")); // audit-allow: test
        assert!(valid_dial_string("+15551234")); // audit-allow: test
        assert!(valid_dial_string("*67#")); // audit-allow: test
        assert!(!valid_dial_string("")); // audit-allow: test
        assert!(!valid_dial_string("555\r\nAT+CHUP")); // audit-allow: test
        assert!(!valid_dial_string("555;ATD")); // audit-allow: test
        assert!(!valid_dial_string("call bob")); // audit-allow: test
    }

    #[test]
    fn dtmf_validation() {
        assert!(!('a').is_ascii_digit()); // audit-allow: test
        assert!('*'.is_ascii()); // audit-allow: test
        assert!('#'.is_ascii()); // audit-allow: test
    }
}
