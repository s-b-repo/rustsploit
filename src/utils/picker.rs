// src/utils/picker.rs
//
// Arrow-key selection picker for the interactive shell: ↑/↓ (and
// PgUp/PgDn/Home/End) move, typing filters the list live, Enter selects,
// Esc/Ctrl-C cancels. Built so the operator never has to copy-paste a
// 30-character module path or a MAC out of a `find` dump and retype it —
// the pain point in `find blue` followed by `use exploits/bluetooth/…`.
//
// Layers, matching the repo's unsafe policy (docs/BAD_PATTERNS.md E4):
//   * termios/byte I/O lives in `crate::native::termios` (the only
//     `unsafe` in this feature);
//   * this file is the safe state machine (`Picker`), the escape-sequence
//     decoder (pure, over byte slices) and the renderer. The state
//     machine is unit-tested without a terminal.
//
// When stdin/stdout is not a tty (pipes, resource scripts, API runs) the
// picker reports itself unavailable and callers fall back to plain text —
// it must never block a headless run waiting for arrow keys.

use std::io::{self, Write};

use crate::native::termios;

/// How many items are drawn at once.
pub(crate) const PAGE_SIZE: usize = 12;

/// One keypress, decoded from the terminal byte stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Key {
    Up,
    Down,
    PageUp,
    PageDown,
    Home,
    End,
    Enter,
    Cancel,
    Backspace,
    Char(char),
    Ignore,
}

/// What a keypress did to the picker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Action {
    /// Redraw and keep going.
    Continue,
    /// Operator confirmed; carries the ORIGINAL item index.
    Select(usize),
    /// Operator cancelled (Esc / Ctrl-C / EOF).
    Cancel,
}

/// Decode one keypress from the leading bytes of a burst read from the
/// terminal. Pure: terminal code collects up to 4 bytes that are already
/// readable and hands them here, so the mapping is testable without a tty.
///
/// Recognised: CR/LF, Ctrl-C, DEL/BS, ESC alone, `ESC [ A/B/C/D/H/F`,
/// `ESC O A/B/C/D/H/F` (application cursor keys), `ESC [ 5~` / `6~` /
/// `1~` / `4~` / `7~` / `8~`, and printable ASCII as filter characters.
/// Anything else is `Ignore` (the picker redraws and waits for the next
/// key) rather than a guessed action.
pub(crate) fn decode_key(bytes: &[u8]) -> Key {
    let Some(&b0) = bytes.first() else {
        return Key::Ignore;
    };
    match b0 {
        b'\r' | b'\n' => Key::Enter,
        0x03 => Key::Cancel, // Ctrl-C
        0x7f | 0x08 => Key::Backspace,
        0x1b => decode_escape(bytes),
        0x09 => Key::Ignore, // Tab has no meaning while filtering
        b if b.is_ascii_graphic() || b == b' ' => Key::Char(char::from(b)),
        _ => Key::Ignore,
    }
}

fn decode_escape(bytes: &[u8]) -> Key {
    // A lone ESC (no following bytes in the burst) is the Cancel key.
    let Some(&b1) = bytes.get(1) else {
        return Key::Cancel;
    };
    match b1 {
        b'[' | b'O' => {}
        _ => return Key::Ignore,
    }
    let Some(&b2) = bytes.get(2) else {
        return Key::Ignore;
    };
    // Handle modified CSI sequences such as Ctrl+Up (`ESC [ 1 ; 5 A`) by
    // checking the final byte instead of mis-decoding `b2 == b'1'` as Home
    // and leaving `5A` to leak into the live filter string.
    if bytes.len() > 3 && bytes.contains(&b';') {
        return match bytes.last().copied() {
            Some(b'A') => Key::Up,
            Some(b'B') => Key::Down,
            Some(b'H') => Key::Home,
            Some(b'F') => Key::End,
            _ => Key::Ignore,
        };
    }
    match b2 {
        b'A' => Key::Up,
        b'B' => Key::Down,
        b'C' | b'D' => Key::Ignore,
        b'H' => Key::Home,
        b'F' => Key::End,
        b'1' | b'5' | b'6' | b'4' | b'7' | b'8' => {
            // CSI <digit>~ forms: PgUp=5, PgDn=6, Home=1/7, End=4/8.
            // Require exact 4-byte `ESC [ <digit> ~` so multi-digit function
            // keys (`ESC [ 1 5 ~` = F5) and truncated sequences are ignored.
            if bytes.len() != 4 || bytes.get(3) != Some(&b'~') {
                return Key::Ignore;
            }
            match b2 {
                b'5' => Key::PageUp,
                b'6' => Key::PageDown,
                b'1' | b'7' => Key::Home,
                _ => Key::End,
            }
        }
        _ => Key::Ignore,
    }
}

/// Selection state: the full item list, the filter, and the cursor
/// position within the filtered view.
#[derive(Debug, Clone)]
pub(crate) struct Picker {
    items: Vec<String>,
    filtered: Vec<usize>,
    /// Cursor position within `filtered` (not within `items`).
    sel: usize,
    filter: String,
}

impl Picker {
    pub(crate) fn new(items: Vec<String>) -> Self {
        let filtered: Vec<usize> = (0..items.len()).collect();
        Self {
            items,
            filtered,
            sel: 0,
            filter: String::new(),
        }
    }

    fn refilter(&mut self) {
        let needle = self.filter.to_ascii_lowercase();
        self.filtered = self
            .items
            .iter()
            .enumerate()
            .filter(|(_, item)| needle.is_empty() || item.to_ascii_lowercase().contains(&needle))
            .map(|(idx, _)| idx)
            .collect();
        self.sel = 0;
    }

    /// Preselect a filtered position (clamped). Used by yes/no prompts so
    /// the default answer is the one Enter confirms, matching the `[y]` /
    /// `[n]` suffix of the text prompt it replaces.
    pub(crate) fn select_initial(&mut self, pos: usize) {
        if !self.filtered.is_empty() {
            self.sel = pos.min(self.filtered.len() - 1);
        }
    }

    /// Original index of the currently highlighted item, if any match.
    pub(crate) fn selected(&self) -> Option<usize> {
        self.filtered.get(self.sel).copied()
    }

    pub(crate) fn filtered_len(&self) -> usize {
        self.filtered.len()
    }

    pub(crate) fn filter(&self) -> &str {
        &self.filter
    }

    /// `(start, end)` window of `filtered` to draw for a page of
    /// `page_size`, scrolled so the cursor is visible.
    pub(crate) fn window(&self, page_size: usize) -> (usize, usize) {
        let len = self.filtered.len();
        if len == 0 || page_size == 0 {
            return (0, 0);
        }
        let start = if self.sel >= page_size {
            self.sel + 1 - page_size
        } else {
            0
        };
        let start = start.min(len.saturating_sub(page_size));
        (start, (start + page_size).min(len))
    }

    /// Apply one keypress. Arrow keys wrap at both ends; Home/End and
    /// PgUp/PgDn clamp. Typing always filters (and resets the cursor to
    /// the first match) — with 41 bluetooth modules or ~700 total, that
    /// is what makes the picker usable without scrolling the world.
    pub(crate) fn handle(&mut self, key: Key) -> Action {
        let len = self.filtered.len();
        match key {
            Key::Cancel => Action::Cancel,
            Key::Enter => match self.selected() {
                Some(idx) => Action::Select(idx),
                None => Action::Continue,
            },
            Key::Up => {
                if len > 0 {
                    self.sel = if self.sel == 0 { len - 1 } else { self.sel - 1 };
                }
                Action::Continue
            }
            Key::Down => {
                if len > 0 {
                    self.sel = if self.sel + 1 >= len { 0 } else { self.sel + 1 };
                }
                Action::Continue
            }
            Key::PageUp => {
                self.sel = self.sel.saturating_sub(PAGE_SIZE);
                Action::Continue
            }
            Key::PageDown => {
                if len > 0 {
                    self.sel = (self.sel + PAGE_SIZE).min(len - 1);
                }
                Action::Continue
            }
            Key::Home => {
                self.sel = 0;
                Action::Continue
            }
            Key::End => {
                if len > 0 {
                    self.sel = len - 1;
                }
                Action::Continue
            }
            Key::Backspace => {
                if self.filter.pop().is_some() {
                    self.refilter();
                }
                Action::Continue
            }
            Key::Char(c) => {
                self.filter.push(c);
                self.refilter();
                Action::Continue
            }
            Key::Ignore => Action::Continue,
        }
    }
}

/// True when an interactive picker can run: stdin and stdout are both
/// ttys. Checked by every caller so piped/resource/API runs keep their
/// existing text behaviour.
pub(crate) fn picker_available() -> bool {
    termios::is_stdio_tty()
}

/// Strip ANSI escape sequences, control characters, and Unicode bidi/format
/// overrides from displayed labels so untrusted names (e.g. Bluetooth device
/// names) cannot inject terminal escape sequences or corrupt line-count redraw
/// math.
fn sanitize_display(text: &str) -> String {
    super::sanitize::scrub_stored_text(text)
}

/// Collect the bytes of one keypress burst: the blocking first byte, then
/// (ONLY for escape sequences starting with ESC) whatever else arrives in the
/// sequence burst. Plain ASCII bytes return immediately so fast typing or
/// pasted text never swallows subsequent characters or Enter.
fn read_key_burst() -> Option<Vec<u8>> {
    let first = termios::read_byte()?;
    let mut bytes = vec![first];
    if first != 0x1b {
        return Some(bytes);
    }
    // Give the rest of an escape sequence a brief chance to arrive;
    // arrow keys send all bytes at once, a lone Esc sends nothing more.
    if !termios::byte_ready(30) {
        return Some(bytes);
    }
    while bytes.len() < 16 && termios::byte_ready(10) {
        match termios::read_byte() {
            Some(b) => {
                bytes.push(b);
                // Stop once a CSI/SS3 sequence reaches its final byte so
                // rapid keystrokes after an arrow key stay in the stream.
                if bytes.len() >= 3 && (0x40..=0x7e).contains(&b) {
                    break;
                }
            }
            None => break,
        }
    }
    Some(bytes)
}

fn render_lines(title: &str, picker: &Picker, page_size: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let filter_suffix = if picker.filter().is_empty() {
        String::new()
    } else {
        format!("  [filter: {}]", sanitize_display(picker.filter()))
    };
    lines.push(format!(
        "{} ({}/{}){}",
        sanitize_display(title),
        picker.filtered_len(),
        picker.items.len(),
        filter_suffix
    ));
    let (start, end) = picker.window(page_size);
    if picker.filtered_len() == 0 {
        lines.push("  (no matches — Backspace to clear the filter)".to_string());
    } else {
        for pos in start..end {
            let Some(&orig_idx) = picker.filtered.get(pos) else {
                continue;
            };
            let Some(item) = picker.items.get(orig_idx) else {
                continue;
            };
            let clean_item = sanitize_display(item);
            if picker.selected() == Some(orig_idx) {
                lines.push(format!("> \x1b[7m{}\x1b[0m", clean_item));
            } else {
                lines.push(format!("  {}", clean_item));
            }
        }
        if start > 0 {
            lines.push(format!("  ↑ {} more above", start));
        }
        if end < picker.filtered_len() {
            lines.push(format!("  ↓ {} more below", picker.filtered_len() - end));
        }
    }
    lines.push("  ↑↓ move · PgUp/PgDn · Enter select · type to filter · Esc cancel".to_string());
    lines
}

/// Synchronous picker — blocks on stdin. Async callers must use
/// [`pick_async`] so the runtime is not parked on a keypress.
pub(crate) fn pick(title: &str, items: &[String]) -> Option<usize> {
    pick_initial(title, items, 0)
}

/// Like [`pick`], with the cursor starting on `initial` (a filtered
/// position, clamped) instead of the first item.
pub(crate) fn pick_initial(title: &str, items: &[String], initial: usize) -> Option<usize> {
    if items.is_empty() || !picker_available() {
        return None;
    }
    let mut picker = Picker::new(items.to_vec());
    picker.select_initial(initial);
    let raw_guard = termios::RawModeGuard::enter()?;
    let mut stdout = io::stdout().lock();

    let mut prev_lines = render_lines(title, &picker, PAGE_SIZE);
    // First draw.
    for (i, line) in prev_lines.iter().enumerate() {
        if i > 0 {
            if let Err(e) = stdout.write_all(b"\r\n") {
                tracing::debug!("picker: draw failed: {e}");
                return None;
            }
        }
        if let Err(e) = stdout.write_all(b"\x1b[2K") {
            tracing::debug!("picker: draw failed: {e}");
            return None;
        }
        if let Err(e) = stdout.write_all(line.as_bytes()) {
            tracing::debug!("picker: draw failed: {e}");
            return None;
        }
    }
    if let Err(e) = stdout.flush() {
        tracing::debug!("picker: flush failed: {e}");
        return None;
    }

    let result = 'render: loop {
        let Some(bytes) = read_key_burst() else {
            break None; // EOF / read error: cancel, never spin.
        };
        match picker.handle(decode_key(&bytes)) {
            Action::Select(idx) => break Some(idx),
            Action::Cancel => break None,
            Action::Continue => {}
        }
        let lines = render_lines(title, &picker, PAGE_SIZE);
        // Move back up to the first picker line, clear it and every line
        // below that the previous frame used, then draw the new frame.
        let up = prev_lines.len().saturating_sub(1);
        if up > 0 {
            let seq = format!("\x1b[{}A", up);
            if let Err(e) = stdout.write_all(seq.as_bytes()) {
                tracing::debug!("picker: redraw failed: {e}");
                break None;
            }
        }
        if let Err(e) = stdout.write_all(b"\r\x1b[J") {
            tracing::debug!("picker: redraw failed: {e}");
            break None;
        }
        for (i, line) in lines.iter().enumerate() {
            if i > 0 {
                if let Err(e) = stdout.write_all(b"\r\n") {
                    tracing::debug!("picker: redraw failed: {e}");
                    break 'render None;
                }
            }
            if let Err(e) = stdout.write_all(line.as_bytes()) {
                tracing::debug!("picker: redraw failed: {e}");
                break 'render None;
            }
        }
        if let Err(e) = stdout.flush() {
            tracing::debug!("picker: flush failed: {e}");
            break None;
        }
        prev_lines = lines;
    };

    // Erase the picker frame and leave exactly one line in the scrollback
    // recording what was chosen (or that the operator cancelled).
    let up = prev_lines.len().saturating_sub(1);
    if up > 0 {
        let seq = format!("\x1b[{}A", up);
        if let Err(e) = stdout.write_all(seq.as_bytes()) {
            tracing::debug!("picker: cleanup failed: {e}");
        }
    }
    if let Err(e) = stdout.write_all(b"\r\x1b[J") {
        tracing::debug!("picker: cleanup failed: {e}");
    }
    let verdict = match result {
        Some(idx) => match items.get(idx) {
            Some(item) => format!("> {}\n", sanitize_display(item)),
            None => ">\n".to_string(),
        },
        None => "> (cancelled)\n".to_string(),
    };
    if let Err(e) = stdout.write_all(verdict.as_bytes()) {
        tracing::debug!("picker: verdict write failed: {e}");
    }
    if let Err(e) = stdout.flush() {
        tracing::debug!("picker: flush failed: {e}");
    }
    drop(stdout);
    drop(raw_guard);
    result
}

/// Async wrapper: the blocking keypress wait runs on a blocking thread,
/// exactly like the shell's rustyline read, so other runtime tasks keep
/// making progress while the operator deliberates.
pub(crate) async fn pick_async(title: &str, items: &[String]) -> Option<usize> {
    if items.is_empty() || !picker_available() {
        return None;
    }
    let title = title.to_string();
    let items = items.to_vec();
    match tokio::task::spawn_blocking(move || pick(&title, &items)).await {
        Ok(result) => result,
        Err(e) => {
            // Surfaced, not swallowed: the caller falls back to text
            // input and the operator (or log) sees why the picker died.
            crate::meprintln!("[!] Arrow-key picker failed ({}); use text input.", e);
            None
        }
    }
}

/// Async picker with an initial cursor position; see [`pick_initial`].
/// Used by the yes/no prompt, where the default answer must be the one a
/// bare Enter confirms.
pub(crate) async fn pick_async_initial(
    title: &str,
    items: &[String],
    initial: usize,
) -> Option<usize> {
    if items.is_empty() || !picker_available() {
        return None;
    }
    let title = title.to_string();
    let items = items.to_vec();
    match tokio::task::spawn_blocking(move || pick_initial(&title, &items, initial)).await {
        Ok(result) => result,
        Err(e) => {
            crate::meprintln!("[!] Arrow-key picker failed ({}); use text input.", e);
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn picker(items: &[&str]) -> Picker {
        Picker::new(items.iter().map(|s| s.to_string()).collect())
    }

    #[test]
    fn arrows_wrap_at_both_ends() {
        let mut p = picker(&["a", "b", "c"]);
        assert_eq!(p.handle(Key::Up), Action::Continue); // audit-allow: test
        assert_eq!(p.selected(), Some(2)); // audit-allow: test
        assert_eq!(p.handle(Key::Down), Action::Continue); // audit-allow: test
        assert_eq!(p.selected(), Some(0)); // audit-allow: test
        assert_eq!(p.handle(Key::Down), Action::Continue); // audit-allow: test
        assert_eq!(p.selected(), Some(1)); // audit-allow: test
    }

    #[test]
    fn enter_selects_original_index_and_esc_cancels() {
        let mut p = picker(&["creds/bluetooth/classic_pin", "exploits/bluetooth/wpair"]);
        assert_eq!(p.handle(Key::Down), Action::Continue); // audit-allow: test
        assert_eq!(p.handle(Key::Enter), Action::Select(1)); // audit-allow: test
        assert_eq!(p.handle(Key::Cancel), Action::Cancel); // audit-allow: test
    }

    #[test]
    fn typing_filters_case_insensitively_and_resets_cursor() {
        let mut p = picker(&[
            "exploits/bluetooth/wpair",
            "exploits/bluetooth/bluffs",
            "scanners/port_scanner",
        ]);
        for c in "BLUETOOTH/WP".chars() {
            assert_eq!(p.handle(Key::Char(c)), Action::Continue); // audit-allow: test
        }
        assert_eq!(p.filtered_len(), 1); // audit-allow: test
        assert_eq!(p.handle(Key::Enter), Action::Select(0)); // audit-allow: test
        // Backspace widens the filter again: 6 removals leave "BLUETOO",
        // which still matches only the two bluetooth paths.
        for _ in 0..6 {
            assert_eq!(p.handle(Key::Backspace), Action::Continue); // audit-allow: test
        }
        assert_eq!(p.filtered_len(), 2); // audit-allow: test
    }

    #[test]
    fn paging_and_ends_clamp_without_wrapping() {
        let items: Vec<String> = (0..41).map(|i| format!("mod{i:02}")).collect();
        let mut p = Picker::new(items);
        assert_eq!(p.handle(Key::End), Action::Continue); // audit-allow: test
        assert_eq!(p.selected(), Some(40)); // audit-allow: test
        assert_eq!(p.handle(Key::PageUp), Action::Continue); // audit-allow: test
        assert_eq!(p.selected(), Some(40 - PAGE_SIZE)); // audit-allow: test
        assert_eq!(p.handle(Key::Home), Action::Continue); // audit-allow: test
        assert_eq!(p.selected(), Some(0)); // audit-allow: test
        assert_eq!(p.handle(Key::PageDown), Action::Continue); // audit-allow: test
        assert_eq!(p.selected(), Some(PAGE_SIZE)); // audit-allow: test
    }

    #[test]
    fn no_match_enter_is_a_noop_not_a_selection() {
        let mut p = picker(&["only"]);
        assert_eq!(p.handle(Key::Char('z')), Action::Continue); // audit-allow: test
        assert_eq!(p.filtered_len(), 0); // audit-allow: test
        assert_eq!(p.handle(Key::Down), Action::Continue); // audit-allow: test
        assert_eq!(p.handle(Key::Enter), Action::Continue); // audit-allow: test
        assert_eq!(p.selected(), None); // audit-allow: test
    }

    #[test]
    fn window_keeps_cursor_visible() {
        let items: Vec<String> = (0..41).map(|i| format!("mod{i:02}")).collect();
        let mut p = Picker::new(items);
        assert_eq!(p.handle(Key::End), Action::Continue); // audit-allow: test
        let (start, end) = p.window(PAGE_SIZE);
        let visible = start <= 40 && 40 < end;
        assert!(visible, "window {start}..{end} must hold cursor"); // audit-allow: test
        assert!(end - start <= PAGE_SIZE); // audit-allow: test
    }

    #[test]
    fn decode_key_maps_terminal_sequences() {
        assert_eq!(decode_key(b"\r"), Key::Enter); // audit-allow: test
        assert_eq!(decode_key(b"\n"), Key::Enter); // audit-allow: test
        assert_eq!(decode_key(b"\x1b[A"), Key::Up); // audit-allow: test
        assert_eq!(decode_key(b"\x1b[B"), Key::Down); // audit-allow: test
        assert_eq!(decode_key(b"\x1bOA"), Key::Up); // audit-allow: test
        assert_eq!(decode_key(b"\x1b[5~"), Key::PageUp); // audit-allow: test
        assert_eq!(decode_key(b"\x1b[6~"), Key::PageDown); // audit-allow: test
        assert_eq!(decode_key(b"\x1b[H"), Key::Home); // audit-allow: test
        assert_eq!(decode_key(b"\x1b[F"), Key::End); // audit-allow: test
        assert_eq!(decode_key(b"\x1b"), Key::Cancel); // audit-allow: test
        assert_eq!(decode_key(b"\x03"), Key::Cancel); // audit-allow: test
        assert_eq!(decode_key(b"\x7f"), Key::Backspace); // audit-allow: test
        assert_eq!(decode_key(b"x"), Key::Char('x')); // audit-allow: test
        assert_eq!(decode_key(b"/"), Key::Char('/')); // audit-allow: test
        assert_eq!(decode_key(b""), Key::Ignore); // audit-allow: test
        assert_eq!(decode_key(b"\t"), Key::Ignore); // audit-allow: test
        // Multi-digit function keys and truncated CSI sequences must not alias Home.
        assert_eq!(decode_key(b"\x1b[15~"), Key::Ignore); // audit-allow: test
        assert_eq!(decode_key(b"\x1b[1"), Key::Ignore); // audit-allow: test
        assert_eq!(decode_key(b"\x1b[1~"), Key::Home); // audit-allow: test
        assert_eq!(sanitize_display("\x1b[2Jdev\u{202E}name"), "devname"); // audit-allow: test
    }
}
