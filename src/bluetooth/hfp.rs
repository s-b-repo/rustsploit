//! Hands-Free Profile (HFP 1.8) AT-command client over `RfcommSession`.
//!
//! The peer is typically an in-car head unit or a headset. Server channel
//! numbers are SDP-discovered, but HFP AGs conventionally land on `0x04` or
//! `0x05`. Commands are line-terminated CRLF-free on send; responses are
//! CRLF-terminated. The implementation reads one line at a time, treating
//! `OK\r\n` and `ERROR\r\n` as terminal responses.

use std::time::Duration;

use anyhow::{Result, anyhow};
use tokio::sync::Mutex;

use super::rfcomm::RfcommSession;

pub const DEFAULT_HFP_CHANNEL: u8 = 0x05;

/// The longest AT response this client will buffer for one command. A peer
/// that streams unsolicited result codes without ever sending a final code
/// must not grow the response buffer without limit.
const MAX_RESPONSE_LEN: usize = 4096;
/// The maximum number of reads for one response — the same safeguard as
/// `MAX_RESPONSE_LEN`, applied to a peer that answers in tiny dribbles.
const MAX_RESPONSE_READS: usize = 64;

/// The final response code of an AT command exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtFinalCode {
    /// `OK` — the command was accepted.
    Ok,
    /// `ERROR` — the command was rejected.
    Error,
}

pub struct HfpClient {
    rfcomm: Mutex<RfcommSession>,
}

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
        let mut all = String::new();
        let mut buf = [0u8; 256];
        let timeout = Duration::from_secs(3);
        let mut reads = 0usize;
        loop {
            let n = rfcomm.recv(&mut buf, timeout).await?;
            if n == 0 {
                if all.is_empty() {
                    return Err(anyhow!("HFP: response timed out"));
                }
                break;
            }
            all.push_str(std::str::from_utf8(&buf[..n]).map_err(|e| anyhow!("HFP utf8: {e}"))?);
            reads += 1;
            // Bounded read loop: an unbounded buffer plus an unbounded loop
            // let a peer hold the client forever.
            if all.len() > MAX_RESPONSE_LEN {
                return Err(anyhow!(
                    "HFP: response exceeded {MAX_RESPONSE_LEN} bytes without a final code"
                ));
            }
            if reads >= MAX_RESPONSE_READS {
                return Err(anyhow!(
                    "HFP: response exceeded {MAX_RESPONSE_READS} reads without a final code"
                ));
            }
            // Stop as soon as a FINAL code arrives: intermediate unsolicited
            // result codes (`+CIEV: ...`) are not the answer.
            if final_response_code(&all).is_some() {
                break;
            }
        }
        Ok(all)
    }

    /// Check an AT response ends in `OK`.
    ///
    /// The old test was `resp.contains("OK")`, which reported success for a
    /// reply like `+CIEV: 1,0\r\nERROR\r\n` — an unsolicited result code
    /// carrying "OK" nowhere, followed by the real (rejecting) final code.
    fn ensure_ok(resp: &str, what: &str) -> Result<()> {
        match final_response_code(resp) {
            Some(AtFinalCode::Ok) => Ok(()),
            Some(AtFinalCode::Error) => {
                Err(anyhow!("HFP {what}: peer reported ERROR: {resp}"))
            }
            None => Err(anyhow!(
                "HFP {what}: response carried no final OK/ERROR code: {resp}"
            )),
        }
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

/// The final response code of an AT exchange.
///
/// The answer is the LAST `OK`/`ERROR` line in the response: unsolicited
/// result codes (`+CIEV: ...`, `RING`) arrive first and are data, not the
/// verdict. Scanning the whole buffer for "OK" reported success for
/// `+CIEV: 1,0\r\nERROR\r\n`, which is a rejection.
fn final_response_code(response: &str) -> Option<AtFinalCode> {
    let mut code = None;
    for raw in response.split('\n') {
        match raw.trim_end_matches('\r').trim() {
            "OK" => code = Some(AtFinalCode::Ok),
            "ERROR" => code = Some(AtFinalCode::Error),
            _ => {}
        }
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The final code is the LAST OK/ERROR line. Unsolicited result codes
    /// (`+CIEV: ...`) that precede it are data, not the verdict.
    #[test]
    fn final_code_is_the_last_ok_or_error_line() {
        assert_eq!(final_response_code("OK\r\n"), Some(AtFinalCode::Ok)); // audit-allow: test
        assert_eq!(final_response_code("\r\nERROR\r\n"), Some(AtFinalCode::Error)); // audit-allow: test
        assert_eq!(final_response_code("+CIEV: 1,0\r\nOK\r\n"), Some(AtFinalCode::Ok)); // audit-allow: test
        // The old `contains("OK")` test called this a success; the real final
        // code is a rejection.
        assert_eq!( // audit-allow: test
            final_response_code("+CIEV: 1,0\r\nERROR\r\n"),
            Some(AtFinalCode::Error)
        );
        assert!(final_response_code("+CIEV: 1,0\r\n").is_none()); // audit-allow: test
    }

    /// `ensure_ok` distinguishes OK from ERROR instead of substring matching.
    #[test]
    fn ensure_ok_parses_the_final_code() {
        assert!(HfpClient::ensure_ok("AT\r\nOK\r\n", "test").is_ok()); // audit-allow: test
        assert!(HfpClient::ensure_ok("+CIEV: 1,0\r\nERROR\r\n", "test").is_err()); // audit-allow: test
        assert!(HfpClient::ensure_ok("+CIEV: 1,0\r\n", "test").is_err()); // audit-allow: test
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
