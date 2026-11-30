use std::collections::HashMap;

use crate::config::SignatureConfig;
use crate::types::{
    EntityKind, MessageEntity, ParseMode, SecurityError, SecurityReason, utf16_len,
};

/// Telegram maximum character count for regular message text.
pub const MAX_MESSAGE_CHARS: usize = 4096;

/// Telegram maximum character count for media captions.
pub const MAX_CAPTION_CHARS: usize = 1024;

/// Hard pre-parse cap on input size in bytes to prevent parser memory/CPU exhaustion.
pub const MAX_PARSE_INPUT_BYTES: usize = 64 * 1024;

/// Maximum recursive delimiter/tag nesting depth permitted during entity parsing.
pub const MAX_NESTING_DEPTH: usize = 32;

/// Target surface determining length limits and emptiness validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageTargetKind {
    Message,
    Caption,
}

impl MessageTargetKind {
    /// Returns the maximum permitted character length for this target.
    pub const fn max_chars(&self) -> usize {
        match self {
            Self::Message => MAX_MESSAGE_CHARS,
            Self::Caption => MAX_CAPTION_CHARS,
        }
    }
}

/// Formatted text with native UTF-16 message entities and signature attribution state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FormattedText {
    pub text: String,
    pub entities: Vec<MessageEntity>,
    pub signature_applied: bool,
}

/// Parses Markdown, HTML, or plain input into plain text plus UTF-16 Telegram entities.
pub fn parse_entities(
    input: &str,
    mode: ParseMode,
) -> Result<(String, Vec<MessageEntity>), SecurityError> {
    if input.len() > MAX_PARSE_INPUT_BYTES {
        return Err(SecurityError::new(
            SecurityReason::LengthExceeded,
            format!("input exceeds maximum parser size of {MAX_PARSE_INPUT_BYTES} bytes"),
        ));
    }

    let mut out = String::new();
    let mut out_u16 = 0usize;
    let mut entities = Vec::new();

    match mode {
        ParseMode::Plain => {
            out.push_str(input);
        }
        ParseMode::Markdown => {
            parse_markdown_into(input, &mut out, &mut out_u16, &mut entities, 0)?;
        }
        ParseMode::Html => {
            let matches = build_html_match_table(input);
            parse_html_range(
                input,
                0,
                input.len(),
                &matches,
                &mut out,
                &mut out_u16,
                &mut entities,
                0,
            )?;
        }
    }

    Ok((out, entities))
}

/// Formats an outgoing message or caption, enforcing `[nosig]` tail-only detection,
/// entity-isolated signature attachment, and post-signature Telegram length caps.
pub fn prepare_outgoing_text(
    raw_input: &str,
    mode: ParseMode,
    signature: &SignatureConfig,
    target: MessageTargetKind,
) -> Result<FormattedText, SecurityError> {
    let (body_raw, opted_out) = strip_trailing_opt_out(raw_input, signature);
    let (mut text, entities) = parse_entities(body_raw, mode)?;

    if target == MessageTargetKind::Message && text.trim().is_empty() {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            "message text cannot be empty",
        ));
    }

    let signature_applied = signature.enabled && !opted_out && !signature.text.is_empty();
    if signature_applied {
        // Append the signature strictly after all body entities are finalized so unclosed
        // formatting marks or tags inside the body can never extend over the signature.
        if !text.is_empty()
            && !signature.text.starts_with(char::is_whitespace)
            && !text.ends_with("\n\n")
        {
            if text.ends_with('\n') {
                text.push('\n');
            } else {
                text.push_str("\n\n");
            }
        }
        text.push_str(&signature.text);
    }

    let char_count = text.chars().count();
    let max_chars = target.max_chars();
    if char_count > max_chars {
        return Err(SecurityError::new(
            SecurityReason::LengthExceeded,
            format!("formatted text length {char_count} exceeds limit of {max_chars} characters"),
        ));
    }

    Ok(FormattedText {
        text,
        entities,
        signature_applied,
    })
}

/// Collapses a trailing AI attribution signature into a compact read label.
pub fn collapse_signature(text: &str, signature_text: &str, collapse_label: &str) -> String {
    if signature_text.is_empty() {
        return text.to_string();
    }
    if let Some(prefix) = text.strip_suffix(signature_text) {
        if prefix.is_empty() {
            collapse_label.to_string()
        } else if !signature_text.starts_with(char::is_whitespace) && prefix.ends_with('\n') {
            let trimmed = prefix.trim_end();
            if trimmed.is_empty() {
                collapse_label.to_string()
            } else {
                format!("{trimmed} {collapse_label}")
            }
        } else if prefix.ends_with(char::is_whitespace) {
            format!("{prefix}{collapse_label}")
        } else {
            format!("{prefix} {collapse_label}")
        }
    } else {
        text.to_string()
    }
}

/// Collapses the default signature (`\n\n— Sent by AI`) into `[via AI]`.
pub fn collapse_default_signature(text: &str) -> String {
    let default = SignatureConfig::default();
    collapse_signature(text, &default.text, &default.collapse_label)
}

fn strip_trailing_opt_out<'a>(raw: &'a str, signature: &SignatureConfig) -> (&'a str, bool) {
    if signature.opt_out_token.is_empty() {
        return (raw, false);
    }
    let trimmed_end = raw.trim_end();
    if let Some(without_token) = trimmed_end.strip_suffix(&signature.opt_out_token) {
        (without_token.trim_end(), true)
    } else {
        (raw, false)
    }
}

fn push_str_u16(out: &mut String, out_u16: &mut usize, s: &str) {
    out.push_str(s);
    *out_u16 += utf16_len(s);
}

fn push_char_u16(out: &mut String, out_u16: &mut usize, ch: char) {
    out.push(ch);
    *out_u16 += ch.len_utf16();
}

struct MarkdownFailedHints {
    no_fence_close_from: usize,
    next_nl_cache: Option<(usize, Option<usize>)>,
    no_rparen_from: usize,
    bold_exhausted: bool,
    strike_exhausted: bool,
    spoiler_exhausted: bool,
    star_exhausted: bool,
    underscore_exhausted: bool,
}

impl MarkdownFailedHints {
    fn new() -> Self {
        Self {
            no_fence_close_from: usize::MAX,
            next_nl_cache: None,
            no_rparen_from: usize::MAX,
            bold_exhausted: false,
            strike_exhausted: false,
            spoiler_exhausted: false,
            star_exhausted: false,
            underscore_exhausted: false,
        }
    }

    fn is_double_exhausted(&self, delim: &str) -> bool {
        match delim {
            "**" => self.bold_exhausted,
            "~~" => self.strike_exhausted,
            "||" => self.spoiler_exhausted,
            _ => false,
        }
    }

    fn mark_double_exhausted(&mut self, delim: &str) {
        match delim {
            "**" => self.bold_exhausted = true,
            "~~" => self.strike_exhausted = true,
            "||" => self.spoiler_exhausted = true,
            _ => {}
        }
    }

    fn is_single_exhausted(&self, marker: u8) -> bool {
        match marker {
            b'*' => self.star_exhausted,
            b'_' => self.underscore_exhausted,
            _ => false,
        }
    }

    fn mark_single_exhausted(&mut self, marker: u8) {
        match marker {
            b'*' => self.star_exhausted = true,
            b'_' => self.underscore_exhausted = true,
            _ => {}
        }
    }
}

fn find_next_newline(input: &str, from: usize, hints: &mut MarkdownFailedHints) -> Option<usize> {
    if let Some((cached_from, cached_nl)) = hints.next_nl_cache {
        if cached_nl.is_none() && from >= cached_from {
            return None;
        }
        if let Some(nl_abs) = cached_nl
            && from <= nl_abs
        {
            return Some(nl_abs);
        }
    }
    let nl_abs = input[from..].find('\n').map(|rel| from + rel);
    hints.next_nl_cache = Some((from, nl_abs));
    nl_abs
}

fn parse_markdown_into(
    input: &str,
    out: &mut String,
    out_u16: &mut usize,
    entities: &mut Vec<MessageEntity>,
    depth: usize,
) -> Result<(), SecurityError> {
    if depth > MAX_NESTING_DEPTH {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!("Markdown nesting depth exceeds maximum of {MAX_NESTING_DEPTH}"),
        ));
    }

    let mut i = 0usize;
    let bytes = input.as_bytes();
    let mut hints = MarkdownFailedHints::new();

    while i < input.len() {
        // Backslash escape for punctuation characters.
        if bytes[i] == b'\\' && i + 1 < input.len() {
            let next_ch = input[i + 1..].chars().next().unwrap();
            if matches!(
                next_ch,
                '\\' | '*' | '_' | '~' | '`' | '[' | ']' | '(' | ')' | '|'
            ) {
                push_char_u16(out, out_u16, next_ch);
                i += 1 + next_ch.len_utf8();
                continue;
            }
        }

        // Fenced code block ```...```
        if input[i..].starts_with("```") {
            let after_start = i + 3;
            if after_start < hints.no_fence_close_from {
                let nl_opt = find_next_newline(input, after_start, &mut hints);
                let line_end = nl_opt.unwrap_or(input.len());
                // Prefer a same-line closing fence before treating text up to `\n` as a header.
                if let Some(close_rel) = input[after_start..line_end].find("```") {
                    let code = &input[after_start..after_start + close_rel];
                    if !code.is_empty() {
                        let start = *out_u16;
                        push_str_u16(out, out_u16, code);
                        let length = *out_u16 - start;
                        entities.push(MessageEntity {
                            offset: start,
                            length,
                            kind: EntityKind::Pre { language: None },
                        });
                    }
                    i = after_start + close_rel + 3;
                    continue;
                }
                if let Some(nl_abs) = nl_opt {
                    let header = input[after_start..nl_abs].trim();
                    let body_start = nl_abs + 1;
                    if body_start < hints.no_fence_close_from {
                        if let Some(close_rel) = input[body_start..].find("```") {
                            let raw_code = &input[body_start..body_start + close_rel];
                            let code = raw_code.strip_suffix('\n').unwrap_or(raw_code);
                            if !code.is_empty() {
                                let start = *out_u16;
                                push_str_u16(out, out_u16, code);
                                let length = *out_u16 - start;
                                let language =
                                    if header.is_empty() || header.contains(char::is_whitespace) {
                                        None
                                    } else {
                                        Some(header.to_string())
                                    };
                                entities.push(MessageEntity {
                                    offset: start,
                                    length,
                                    kind: EntityKind::Pre { language },
                                });
                            }
                            i = body_start + close_rel + 3;
                            continue;
                        }
                        hints.no_fence_close_from = hints.no_fence_close_from.min(body_start);
                    }
                } else {
                    hints.no_fence_close_from = hints.no_fence_close_from.min(after_start);
                }
            }
            push_str_u16(out, out_u16, "```");
            i += 3;
            continue;
        }

        // Inline code `...`
        if bytes[i] == b'`' {
            if let Some(close_rel) = input[i + 1..].find('`') {
                let code = &input[i + 1..i + 1 + close_rel];
                if !code.is_empty() && !code.contains('\n') {
                    let start = *out_u16;
                    push_str_u16(out, out_u16, code);
                    let length = *out_u16 - start;
                    entities.push(MessageEntity {
                        offset: start,
                        length,
                        kind: EntityKind::Code,
                    });
                    i = i + 1 + close_rel + 1;
                    continue;
                }
            }
            push_char_u16(out, out_u16, '`');
            i += 1;
            continue;
        }

        // Two-character formatting markers: **, ~~, ||
        if let Some((delim, kind)) = match_double_delim(&input[i..]) {
            if !hints.is_double_exhausted(delim) {
                if let Some(close_idx) = find_closing_double_delim(input, i + 2, delim) {
                    let inner = &input[i + 2..close_idx];
                    if !inner.is_empty() {
                        let start = *out_u16;
                        parse_markdown_into(inner, out, out_u16, entities, depth + 1)?;
                        let length = *out_u16 - start;
                        if length > 0 {
                            entities.push(MessageEntity {
                                offset: start,
                                length,
                                kind,
                            });
                        }
                        i = close_idx + 2;
                        continue;
                    }
                } else {
                    hints.mark_double_exhausted(delim);
                }
            }
            push_str_u16(out, out_u16, delim);
            i += 2;
            continue;
        }

        // Links: [label](url)
        if bytes[i] == b'['
            && let Some((label_slice, url, end_idx)) =
                parse_markdown_link(input, i, &mut hints.no_rparen_from)
        {
            let start = *out_u16;
            parse_markdown_into(label_slice, out, out_u16, entities, depth + 1)?;
            let length = *out_u16 - start;
            if length > 0 {
                entities.push(MessageEntity {
                    offset: start,
                    length,
                    kind: EntityKind::TextUrl { url },
                });
            }
            i = end_idx;
            continue;
        }

        // Single-character italic markers: * or _
        if (bytes[i] == b'*' || bytes[i] == b'_') && !hints.is_single_exhausted(bytes[i]) {
            match find_closing_single_italic(input, i, bytes[i]) {
                ItalicCloseSearch::Found(close_idx) => {
                    let inner = &input[i + 1..close_idx];
                    let start = *out_u16;
                    parse_markdown_into(inner, out, out_u16, entities, depth + 1)?;
                    let length = *out_u16 - start;
                    if length > 0 {
                        entities.push(MessageEntity {
                            offset: start,
                            length,
                            kind: EntityKind::Italic,
                        });
                    }
                    i = close_idx + 1;
                    continue;
                }
                ItalicCloseSearch::Exhausted => {
                    hints.mark_single_exhausted(bytes[i]);
                }
                ItalicCloseSearch::EarlyReject => {}
            }
        }

        let ch = input[i..].chars().next().unwrap();
        push_char_u16(out, out_u16, ch);
        i += ch.len_utf8();
    }

    Ok(())
}

fn match_double_delim(slice: &str) -> Option<(&'static str, EntityKind)> {
    if slice.starts_with("**") {
        Some(("**", EntityKind::Bold))
    } else if slice.starts_with("~~") {
        Some(("~~", EntityKind::Strike))
    } else if slice.starts_with("||") {
        Some(("||", EntityKind::Spoiler))
    } else {
        None
    }
}

fn skip_escape_or_inline_code(input: &str, i: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    if bytes[i] == b'\\' && i + 1 < input.len() {
        let next_ch = input[i + 1..].chars().next()?;
        if matches!(
            next_ch,
            '\\' | '*' | '_' | '~' | '`' | '[' | ']' | '(' | ')' | '|'
        ) {
            return Some(i + 1 + next_ch.len_utf8());
        }
    }
    if bytes[i] == b'`'
        && let Some(close_rel) = input[i + 1..].find('`')
    {
        let code = &input[i + 1..i + 1 + close_rel];
        if !code.is_empty() && !code.contains('\n') {
            return Some(i + 1 + close_rel + 1);
        }
    }
    None
}

fn find_closing_double_delim(input: &str, start: usize, delim: &str) -> Option<usize> {
    let mut i = start;
    while i < input.len() {
        if let Some(next_i) = skip_escape_or_inline_code(input, i) {
            i = next_i;
            continue;
        }
        if input[i..].starts_with(delim) {
            return Some(i);
        }
        let ch = input[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    None
}

enum ItalicCloseSearch {
    Found(usize),
    EarlyReject,
    Exhausted,
}

fn find_closing_single_italic(input: &str, open_idx: usize, marker: u8) -> ItalicCloseSearch {
    let after_open = &input[open_idx + 1..];
    let Some(first_inner) = after_open.chars().next() else {
        return ItalicCloseSearch::EarlyReject;
    };
    if first_inner.is_whitespace() {
        return ItalicCloseSearch::EarlyReject;
    }

    if marker == b'_'
        && let Some(prev) = input[..open_idx].chars().next_back()
        && prev.is_alphanumeric()
    {
        return ItalicCloseSearch::EarlyReject;
    }

    let bytes = input.as_bytes();
    let mut i = open_idx + 1;
    while i < input.len() {
        if let Some(next_i) = skip_escape_or_inline_code(input, i) {
            i = next_i;
            continue;
        }
        if bytes[i] == marker {
            // Avoid matching double marker (e.g. `**`).
            if i + 1 < input.len() && bytes[i + 1] == marker {
                i += 2;
                continue;
            }
            if i == open_idx + 1 {
                return ItalicCloseSearch::EarlyReject;
            }
            let Some(prev_ch) = input[..i].chars().next_back() else {
                return ItalicCloseSearch::EarlyReject;
            };
            if prev_ch.is_whitespace() {
                let ch = input[i..].chars().next().unwrap();
                i += ch.len_utf8();
                continue;
            }
            if marker == b'_'
                && let Some(next_ch) = input[i + 1..].chars().next()
                && next_ch.is_alphanumeric()
            {
                let ch = input[i..].chars().next().unwrap();
                i += ch.len_utf8();
                continue;
            }
            return ItalicCloseSearch::Found(i);
        }
        let ch = input[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    ItalicCloseSearch::Exhausted
}

fn parse_markdown_link<'a>(
    input: &'a str,
    open_bracket: usize,
    no_rparen_from: &mut usize,
) -> Option<(&'a str, String, usize)> {
    let bytes = input.as_bytes();
    let mut i = open_bracket + 1;
    let mut close_bracket = None;

    while i < input.len() {
        if bytes[i] == b'\\' && i + 1 < input.len() {
            let next_ch = input[i + 1..].chars().next().unwrap();
            i += 1 + next_ch.len_utf8();
            continue;
        }
        if bytes[i] == b'[' || bytes[i] == b'\n' {
            return None;
        }
        if bytes[i] == b']' {
            close_bracket = Some(i);
            break;
        }
        let ch = input[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }

    let close_bracket = close_bracket?;
    if close_bracket == open_bracket + 1 || !input[close_bracket + 1..].starts_with('(') {
        return None;
    }

    let url_start = close_bracket + 2;
    if url_start >= *no_rparen_from {
        return None;
    }

    let mut j = url_start;
    let mut paren_depth = 1usize;
    let mut saw_rparen = false;
    while j < input.len() {
        match bytes[j] {
            b'(' => {
                paren_depth += 1;
                if paren_depth > MAX_NESTING_DEPTH {
                    return None;
                }
            }
            b')' => {
                saw_rparen = true;
                paren_depth -= 1;
                if paren_depth == 0 {
                    let raw_url = input[url_start..j].trim();
                    if is_safe_url(raw_url) {
                        return Some((
                            &input[open_bracket + 1..close_bracket],
                            raw_url.to_string(),
                            j + 1,
                        ));
                    }
                    return None;
                }
            }
            b'\n' | b' ' | b'\t' => return None,
            _ => {}
        }
        let ch = input[j..].chars().next().unwrap();
        j += ch.len_utf8();
    }
    if !saw_rparen {
        *no_rparen_from = (*no_rparen_from).min(url_start);
    }
    None
}

fn is_safe_url(url: &str) -> bool {
    if url.is_empty()
        || url.len() > 2048
        || url.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    let lower = url.to_ascii_lowercase();
    for prefix in ["https://", "http://", "tg://", "mailto:"] {
        if let Some(rest) = lower.strip_prefix(prefix) {
            return !rest.is_empty();
        }
    }
    false
}

fn find_html_tag_end(input: &str, open_lt: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    let mut j = open_lt + 1;
    while j < bytes.len() {
        if bytes[j] == b'<' {
            return None;
        }
        if bytes[j] == b'>' {
            return Some(j);
        }
        j += 1;
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
enum HtmlTagFamily {
    Bold = 0,
    Italic = 1,
    Strike = 2,
    Spoiler = 3,
    Code = 4,
    Pre = 5,
    Link = 6,
}

fn html_tag_family(name: &str) -> Option<HtmlTagFamily> {
    if name.eq_ignore_ascii_case("b") || name.eq_ignore_ascii_case("strong") {
        Some(HtmlTagFamily::Bold)
    } else if name.eq_ignore_ascii_case("i") || name.eq_ignore_ascii_case("em") {
        Some(HtmlTagFamily::Italic)
    } else if name.eq_ignore_ascii_case("s")
        || name.eq_ignore_ascii_case("strike")
        || name.eq_ignore_ascii_case("del")
    {
        Some(HtmlTagFamily::Strike)
    } else if name.eq_ignore_ascii_case("spoiler") || name.eq_ignore_ascii_case("tg-spoiler") {
        Some(HtmlTagFamily::Spoiler)
    } else if name.eq_ignore_ascii_case("code") {
        Some(HtmlTagFamily::Code)
    } else if name.eq_ignore_ascii_case("pre") {
        Some(HtmlTagFamily::Pre)
    } else if name.eq_ignore_ascii_case("a") {
        Some(HtmlTagFamily::Link)
    } else {
        None
    }
}

fn build_html_match_table(input: &str) -> HashMap<usize, (usize, usize)> {
    let mut matches = HashMap::new();
    let mut stacks: [Vec<usize>; 7] = Default::default();
    let bytes = input.as_bytes();

    // Pre-count closing `</code>` and `</pre>` tags so literal markup inside closed
    // code/pre blocks cannot corrupt outer formatting stacks in linear time.
    let mut rem_close_code = 0usize;
    let mut rem_close_pre = 0usize;
    let mut scan = 0usize;
    while scan < input.len() {
        if bytes[scan] == b'<'
            && let Some(gt) = find_html_tag_end(input, scan)
        {
            let inside = input[scan + 1..gt].trim();
            if let Some(close_name) = inside.strip_prefix('/') {
                match html_tag_family(close_name.trim()) {
                    Some(HtmlTagFamily::Code) => rem_close_code += 1,
                    Some(HtmlTagFamily::Pre) => rem_close_pre += 1,
                    _ => {}
                }
            }
            scan = gt + 1;
            continue;
        }
        let ch = input[scan..].chars().next().unwrap();
        scan += ch.len_utf8();
    }

    let mut active_code: Option<usize> = None;
    let mut active_pre: Option<usize> = None;
    let mut i = 0usize;

    while i < input.len() {
        if bytes[i] == b'<'
            && let Some(gt) = find_html_tag_end(input, i)
        {
            let inside = input[i + 1..gt].trim();
            if let Some(close_name) = inside.strip_prefix('/') {
                if let Some(fam) = html_tag_family(close_name.trim()) {
                    match fam {
                        HtmlTagFamily::Code => {
                            rem_close_code = rem_close_code.saturating_sub(1);
                        }
                        HtmlTagFamily::Pre => {
                            rem_close_pre = rem_close_pre.saturating_sub(1);
                        }
                        _ => {}
                    }
                    if let Some(open_pos) = active_code {
                        if fam == HtmlTagFamily::Code {
                            matches.insert(open_pos, (i, gt + 1));
                            active_code = None;
                        }
                    } else if let Some(open_pos) = active_pre {
                        if fam == HtmlTagFamily::Pre {
                            matches.insert(open_pos, (i, gt + 1));
                            active_pre = None;
                        }
                    } else if let Some(open_pos) = stacks[fam as usize].pop() {
                        matches.insert(open_pos, (i, gt + 1));
                    }
                }
            } else if !inside.is_empty() && !inside.ends_with('/') {
                let open_name = inside.split_whitespace().next().unwrap_or("");
                if let Some(fam) = html_tag_family(open_name) {
                    if active_code.is_some() || active_pre.is_some() {
                        // Everything inside a closed `<code>...</code>` or `<pre>...</pre>` span is literal text.
                    } else if fam == HtmlTagFamily::Code && rem_close_code > 0 {
                        active_code = Some(i);
                    } else if fam == HtmlTagFamily::Pre && rem_close_pre > 0 {
                        active_pre = Some(i);
                    } else {
                        stacks[fam as usize].push(i);
                    }
                }
            }
            i = gt + 1;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }

    matches
}

#[allow(clippy::too_many_arguments)]
fn parse_html_range(
    input: &str,
    start: usize,
    end: usize,
    matches: &HashMap<usize, (usize, usize)>,
    out: &mut String,
    out_u16: &mut usize,
    entities: &mut Vec<MessageEntity>,
    depth: usize,
) -> Result<(), SecurityError> {
    if depth > MAX_NESTING_DEPTH {
        return Err(SecurityError::new(
            SecurityReason::InvalidInput,
            format!("HTML nesting depth exceeds maximum of {MAX_NESTING_DEPTH}"),
        ));
    }

    let mut i = start;
    let bytes = input.as_bytes();
    let bounded = &input[..end];

    while i < end {
        if bytes[i] == b'&'
            && let Some((decoded, advance)) = decode_html_entity(&bounded[i..])
        {
            push_str_u16(out, out_u16, &decoded);
            i += advance;
            continue;
        }

        if bytes[i] == b'<'
            && let Some(gt) = find_html_tag_end(bounded, i)
        {
            let tag_content = &input[i + 1..gt];
            if let Some(parsed_tag) = parse_open_html_tag(tag_content)
                && let Some(&(close_start, close_end)) = matches.get(&i)
                && close_end <= end
            {
                let inner_start = gt + 1;
                let inner = &input[inner_start..close_start];

                // Handle `<pre><code class="language-...">...</code></pre>`.
                if parsed_tag.tag_name == "pre"
                    && let Some((lang, code_inner)) = unwrap_pre_code_child(inner)
                {
                    let entity_start = *out_u16;
                    push_str_u16(out, out_u16, &decode_html_text(code_inner));
                    let length = *out_u16 - entity_start;
                    if length > 0 {
                        entities.push(MessageEntity {
                            offset: entity_start,
                            length,
                            kind: EntityKind::Pre { language: lang },
                        });
                    }
                    i = close_end;
                    continue;
                }

                let entity_start = *out_u16;
                if matches!(parsed_tag.tag_name.as_str(), "code" | "pre") {
                    push_str_u16(out, out_u16, &decode_html_text(inner));
                } else {
                    parse_html_range(
                        input,
                        inner_start,
                        close_start,
                        matches,
                        out,
                        out_u16,
                        entities,
                        depth + 1,
                    )?;
                }
                let length = *out_u16 - entity_start;
                if length > 0 {
                    entities.push(MessageEntity {
                        offset: entity_start,
                        length,
                        kind: parsed_tag.kind,
                    });
                }
                i = close_end;
                continue;
            }
        }

        let ch = bounded[i..].chars().next().unwrap();
        push_char_u16(out, out_u16, ch);
        i += ch.len_utf8();
    }

    Ok(())
}

struct HtmlTagInfo {
    tag_name: String,
    kind: EntityKind,
}

fn parse_open_html_tag(tag_content: &str) -> Option<HtmlTagInfo> {
    let trimmed = tag_content.trim();
    if trimmed.is_empty() || trimmed.starts_with('/') || trimmed.ends_with('/') {
        return None;
    }
    let mut parts = trimmed.splitn(2, char::is_whitespace);
    let raw_name = parts.next()?.to_ascii_lowercase();
    let attrs = parts.next().unwrap_or("");

    let kind = match raw_name.as_str() {
        "b" | "strong" => EntityKind::Bold,
        "i" | "em" => EntityKind::Italic,
        "s" | "strike" | "del" => EntityKind::Strike,
        "code" => EntityKind::Code,
        "pre" => EntityKind::Pre {
            language: extract_language_attr(attrs),
        },
        "spoiler" | "tg-spoiler" => EntityKind::Spoiler,
        "a" => {
            let href = extract_attr_value(attrs, "href")?;
            let decoded = decode_html_text(&href);
            if !is_safe_url(&decoded) {
                return None;
            }
            EntityKind::TextUrl { url: decoded }
        }
        _ => return None,
    };

    Some(HtmlTagInfo {
        tag_name: raw_name,
        kind,
    })
}

fn extract_attr_value(attrs: &str, name: &str) -> Option<String> {
    let bytes = attrs.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
            i += 1;
        }
        let attr_name = &attrs[name_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let value = if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let val_start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                if i >= bytes.len() {
                    return None;
                }
                let val = &attrs[val_start..i];
                i += 1;
                Some(val)
            } else {
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                None
            };
            if attr_name.eq_ignore_ascii_case(name) {
                return value.map(str::to_string);
            }
        }
    }
    None
}

fn extract_language_attr(attrs: &str) -> Option<String> {
    let class_val = extract_attr_value(attrs, "class")?;
    for token in class_val.split_whitespace() {
        if let Some(lang) = token.strip_prefix("language-")
            && !lang.is_empty()
        {
            return Some(lang.to_string());
        }
    }
    None
}

fn unwrap_pre_code_child(inner: &str) -> Option<(Option<String>, &str)> {
    let trimmed = inner.trim();
    if !trimmed.starts_with('<') {
        return None;
    }
    let gt = find_html_tag_end(trimmed, 0)?;
    let open_inner = trimmed[1..gt].trim();
    let mut parts = open_inner.splitn(2, char::is_whitespace);
    let name = parts.next()?.to_ascii_lowercase();
    if name != "code" {
        return None;
    }
    let attrs = parts.next().unwrap_or("");
    let lang = extract_language_attr(attrs);
    let rest = &trimmed[gt + 1..];
    let lower_rest = rest.to_ascii_lowercase();
    if lower_rest.ends_with("</code>") {
        let end = rest.len() - "</code>".len();
        let code_inner = &rest[..end];
        let bytes = code_inner.as_bytes();
        let mut idx = 0usize;
        while idx < bytes.len() {
            if bytes[idx] == b'<'
                && let Some(tag_end) = find_html_tag_end(code_inner, idx)
            {
                let inside = code_inner[idx + 1..tag_end].trim();
                if let Some(close_name) = inside.strip_prefix('/')
                    && html_tag_family(close_name.trim()) == Some(HtmlTagFamily::Code)
                {
                    return None;
                }
                idx = tag_end + 1;
                continue;
            }
            idx += 1;
        }
        Some((lang, code_inner))
    } else {
        None
    }
}

fn decode_html_entity(slice: &str) -> Option<(String, usize)> {
    let bytes = slice.as_bytes();
    let max_scan = bytes.len().min(11);
    let semi = bytes[..max_scan].iter().position(|&b| b == b';')?;
    if semi > 10 {
        return None;
    }
    let entity = &slice[1..semi];
    let decoded = match entity {
        "lt" => "<".to_string(),
        "gt" => ">".to_string(),
        "amp" => "&".to_string(),
        "quot" => "\"".to_string(),
        "apos" | "#39" => "'".to_string(),
        _ => return None,
    };
    Some((decoded, semi + 1))
}

fn decode_html_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < input.len() {
        if input.as_bytes()[i] == b'&'
            && let Some((decoded, adv)) = decode_html_entity(&input[i..])
        {
            out.push_str(&decoded);
            i += adv;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{EntityKind, utf16_len};

    #[test]
    fn markdown_entities_compute_exact_utf16_offsets() {
        let input =
            "Hi 😀 **bold** _italic_ ~~gone~~ `code` ||secret|| [site](https://example.com)";
        let (plain, entities) = parse_entities(input, ParseMode::Markdown).unwrap();

        assert_eq!(plain, "Hi 😀 bold italic gone code secret site");
        assert!(entities.contains(&MessageEntity {
            offset: utf16_len("Hi 😀 "),
            length: utf16_len("bold"),
            kind: EntityKind::Bold,
        }));
        assert!(entities.contains(&MessageEntity {
            offset: utf16_len("Hi 😀 bold "),
            length: utf16_len("italic"),
            kind: EntityKind::Italic,
        }));
        assert!(entities.contains(&MessageEntity {
            offset: utf16_len("Hi 😀 bold italic "),
            length: utf16_len("gone"),
            kind: EntityKind::Strike,
        }));
        assert!(entities.contains(&MessageEntity {
            offset: utf16_len("Hi 😀 bold italic gone "),
            length: utf16_len("code"),
            kind: EntityKind::Code,
        }));
        assert!(entities.contains(&MessageEntity {
            offset: utf16_len("Hi 😀 bold italic gone code "),
            length: utf16_len("secret"),
            kind: EntityKind::Spoiler,
        }));
        assert!(entities.contains(&MessageEntity {
            offset: utf16_len("Hi 😀 bold italic gone code secret "),
            length: utf16_len("site"),
            kind: EntityKind::TextUrl {
                url: "https://example.com".to_string()
            },
        }));
    }

    #[test]
    fn fenced_code_block_preserves_inner_markup_literally() {
        let input = "Look:\n```rust\nlet x = **not_bold**;\n```";
        let (plain, entities) = parse_entities(input, ParseMode::Markdown).unwrap();
        assert_eq!(plain, "Look:\nlet x = **not_bold**;");
        assert_eq!(
            entities,
            vec![MessageEntity {
                offset: utf16_len("Look:\n"),
                length: utf16_len("let x = **not_bold**;"),
                kind: EntityKind::Pre {
                    language: Some("rust".to_string())
                },
            }]
        );
    }

    #[test]
    fn same_line_fenced_code_blocks_before_newline_do_not_swallow_following_lines() {
        let input = "```one```\n```two```";
        let (plain, entities) = parse_entities(input, ParseMode::Markdown).unwrap();
        assert_eq!(plain, "one\ntwo");
        assert_eq!(
            entities,
            vec![
                MessageEntity {
                    offset: 0,
                    length: utf16_len("one"),
                    kind: EntityKind::Pre { language: None },
                },
                MessageEntity {
                    offset: utf16_len("one\n"),
                    length: utf16_len("two"),
                    kind: EntityKind::Pre { language: None },
                },
            ]
        );

        let mixed = "```inline``` and\n```python\nprint(1)\n```";
        let (mixed_plain, mixed_entities) = parse_entities(mixed, ParseMode::Markdown).unwrap();
        assert_eq!(mixed_plain, "inline and\nprint(1)");
        assert_eq!(
            mixed_entities,
            vec![
                MessageEntity {
                    offset: 0,
                    length: utf16_len("inline"),
                    kind: EntityKind::Pre { language: None },
                },
                MessageEntity {
                    offset: utf16_len("inline and\n"),
                    length: utf16_len("print(1)"),
                    kind: EntityKind::Pre {
                        language: Some("python".to_string())
                    },
                },
            ]
        );
    }

    #[test]
    fn snake_case_identifiers_do_not_trigger_italic() {
        let (plain, entities) = parse_entities("foo_bar_baz", ParseMode::Markdown).unwrap();
        assert_eq!(plain, "foo_bar_baz");
        assert!(entities.is_empty());
    }

    #[test]
    fn nosig_works_only_at_very_end_of_input() {
        let sig = SignatureConfig::default();

        let middle = prepare_outgoing_text(
            "[nosig] Hello world",
            ParseMode::Markdown,
            &sig,
            MessageTargetKind::Message,
        )
        .unwrap();
        assert!(middle.signature_applied);
        assert!(middle.text.ends_with(&sig.text));
        assert!(middle.text.starts_with("[nosig] Hello world"));

        let end = prepare_outgoing_text(
            "Hello world [nosig]  \n",
            ParseMode::Markdown,
            &sig,
            MessageTargetKind::Message,
        )
        .unwrap();
        assert!(!end.signature_applied);
        assert_eq!(end.text, "Hello world");
    }

    #[test]
    fn trailing_opt_out_token_is_stripped_even_when_signature_disabled() {
        let sig = SignatureConfig {
            enabled: false,
            ..SignatureConfig::default()
        };

        let sent = prepare_outgoing_text(
            "See you at 5 [nosig]  \n",
            ParseMode::Markdown,
            &sig,
            MessageTargetKind::Message,
        )
        .unwrap();
        assert!(!sent.signature_applied);
        assert_eq!(sent.text, "See you at 5");

        // Mid-message occurrence stays literal even when signature is disabled.
        let middle = prepare_outgoing_text(
            "[nosig] literal mention",
            ParseMode::Plain,
            &sig,
            MessageTargetKind::Message,
        )
        .unwrap();
        assert!(!middle.signature_applied);
        assert_eq!(middle.text, "[nosig] literal mention");

        // Token-only message must still fail as empty rather than sending blank text.
        let err = prepare_outgoing_text(
            "  [nosig]  ",
            ParseMode::Plain,
            &sig,
            MessageTargetKind::Message,
        )
        .unwrap_err();
        assert_eq!(err.reason, SecurityReason::InvalidInput);
    }

    #[test]
    fn unclosed_spoiler_or_link_cannot_swallow_signature() {
        let sig = SignatureConfig::default();

        let md_unclosed = prepare_outgoing_text(
            "secret ||unclosed and [link](https://example.com",
            ParseMode::Markdown,
            &sig,
            MessageTargetKind::Message,
        )
        .unwrap();
        assert!(md_unclosed.signature_applied);
        assert!(md_unclosed.text.ends_with(&sig.text));
        let body_len = utf16_len(&md_unclosed.text) - utf16_len(&sig.text);
        for ent in &md_unclosed.entities {
            assert!(ent.offset + ent.length <= body_len);
        }

        let html_unclosed = prepare_outgoing_text(
            "hello <spoiler>unclosed <a href=\"https://evil.example\">trap",
            ParseMode::Html,
            &sig,
            MessageTargetKind::Message,
        )
        .unwrap();
        assert!(html_unclosed.signature_applied);
        assert!(html_unclosed.text.ends_with(&sig.text));
        let html_body_len = utf16_len(&html_unclosed.text) - utf16_len(&sig.text);
        for ent in &html_unclosed.entities {
            assert!(ent.offset + ent.length <= html_body_len);
        }
    }

    #[test]
    fn length_limits_check_full_text_including_signature() {
        let sig = SignatureConfig::default();
        let sig_chars = sig.text.chars().count();

        let near_msg_limit = "a".repeat(MAX_MESSAGE_CHARS - sig_chars + 1);
        let err = prepare_outgoing_text(
            &near_msg_limit,
            ParseMode::Plain,
            &sig,
            MessageTargetKind::Message,
        )
        .unwrap_err();
        assert_eq!(err.reason, SecurityReason::LengthExceeded);

        // Opting out of signature fits cleanly within 4096 chars.
        let with_nosig = format!("{near_msg_limit} [nosig]");
        let ok = prepare_outgoing_text(
            &with_nosig,
            ParseMode::Plain,
            &sig,
            MessageTargetKind::Message,
        )
        .unwrap();
        assert!(!ok.signature_applied);
        assert_eq!(ok.text.chars().count(), MAX_MESSAGE_CHARS - sig_chars + 1);

        let near_cap_limit = "b".repeat(MAX_CAPTION_CHARS - sig_chars + 1);
        let cap_err = prepare_outgoing_text(
            &near_cap_limit,
            ParseMode::Plain,
            &sig,
            MessageTargetKind::Caption,
        )
        .unwrap_err();
        assert_eq!(cap_err.reason, SecurityReason::LengthExceeded);
    }

    #[test]
    fn signature_collapse_replaces_trailing_attribution() {
        assert_eq!(
            collapse_default_signature("Status update\n\n— Sent by AI"),
            "Status update [via AI]"
        );
        assert_eq!(
            collapse_default_signature("Untouched plain message"),
            "Untouched plain message"
        );
    }

    #[test]
    fn signature_without_leading_whitespace_adds_paragraph_separator() {
        let sig = SignatureConfig {
            enabled: true,
            text: "— Sent by AI".to_string(),
            opt_out_token: "[nosig]".to_string(),
            collapse_label: "[via AI]".to_string(),
        };

        for mode in [ParseMode::Plain, ParseMode::Markdown] {
            let formatted =
                prepare_outgoing_text("Hello world", mode, &sig, MessageTargetKind::Message)
                    .unwrap();
            assert_eq!(formatted.text, "Hello world\n\n— Sent by AI");
            assert_eq!(
                collapse_signature(&formatted.text, &sig.text, &sig.collapse_label),
                "Hello world [via AI]"
            );
        }

        let single_nl = prepare_outgoing_text(
            "Hello world\n",
            ParseMode::Plain,
            &sig,
            MessageTargetKind::Message,
        )
        .unwrap();
        assert_eq!(single_nl.text, "Hello world\n\n— Sent by AI");

        let empty_caption =
            prepare_outgoing_text("", ParseMode::Plain, &sig, MessageTargetKind::Caption).unwrap();
        assert_eq!(empty_caption.text, "— Sent by AI");
        assert!(empty_caption.signature_applied);
    }

    #[test]
    fn html_parses_closed_tags_and_rejects_unsafe_url_schemes() {
        let (plain, entities) = parse_entities(
            "<b>hi</b> <a href=\"https://example.com\">ok</a> <a href=\"javascript:alert(1)\">bad</a>",
            ParseMode::Html,
        )
        .unwrap();
        assert_eq!(plain, "hi ok <a href=\"javascript:alert(1)\">bad</a>");
        assert_eq!(entities.len(), 2);
        assert_eq!(entities[0].kind, EntityKind::Bold);
        assert_eq!(
            entities[1].kind,
            EntityKind::TextUrl {
                url: "https://example.com".to_string()
            }
        );
    }

    #[test]
    fn parser_enforces_preparse_byte_cap() {
        let oversized = "a".repeat(64 * 1024 + 1);
        for mode in [ParseMode::Plain, ParseMode::Markdown, ParseMode::Html] {
            let err = parse_entities(&oversized, mode).unwrap_err();
            assert_eq!(err.reason, SecurityReason::LengthExceeded);
        }
    }

    #[test]
    fn html_rejects_excessive_nesting_depth_without_stack_overflow() {
        let nested_32 = format!("{}ok{}", "<b>".repeat(32), "</b>".repeat(32));
        let (plain_32, ents_32) = parse_entities(&nested_32, ParseMode::Html).unwrap();
        assert_eq!(plain_32, "ok");
        assert_eq!(ents_32.len(), 32);

        let nested_33 = format!("{}ok{}", "<b>".repeat(33), "</b>".repeat(33));
        let err_33 = parse_entities(&nested_33, ParseMode::Html).unwrap_err();
        assert_eq!(err_33.reason, SecurityReason::InvalidInput);

        let nested_5000 = format!("{}x{}", "<b>".repeat(5_000), "</b>".repeat(5_000));
        let err_5000 = parse_entities(&nested_5000, ParseMode::Html).unwrap_err();
        assert_eq!(err_5000.reason, SecurityReason::InvalidInput);

        let valid_nested = "<b><i><u><s><tg-spoiler>deep</tg-spoiler></s></u></i></b>";
        let (plain, entities) = parse_entities(valid_nested, ParseMode::Html).unwrap();
        assert_eq!(plain, "<u>deep</u>");
        assert_eq!(entities.len(), 4);
    }

    #[test]
    fn parser_handles_unclosed_markup_in_linear_time() {
        let unclosed_html = "<b>".repeat(10_000);
        let unclosed_angles = format!("{}>", "<".repeat(60_000));
        let unclosed_amps = "&".repeat(60_000);
        let unclosed_star = "*a ".repeat(4_000);
        let unclosed_underscore = "_a ".repeat(4_000);
        let unclosed_bold = format!("**{}", "`x**` ".repeat(2_000));
        let paired_bold = "**a ".repeat(4_000);
        let unclosed_link = "[a](http://x".repeat(3_000);
        let many_same_line_fences = format!("{}\nhello", "```a ".repeat(3_000));
        let unclosed_fence = format!("```lang\n{}", "a ".repeat(3_000));

        let start = std::time::Instant::now();
        let (html_plain, html_ents) = parse_entities(&unclosed_html, ParseMode::Html).unwrap();
        assert_eq!(html_plain, unclosed_html);
        assert!(html_ents.is_empty());

        assert_eq!(
            parse_entities(&unclosed_angles, ParseMode::Html).unwrap().0,
            unclosed_angles
        );
        assert_eq!(
            parse_entities(&unclosed_amps, ParseMode::Html).unwrap().0,
            unclosed_amps
        );

        for md in [
            &unclosed_star,
            &unclosed_underscore,
            &unclosed_link,
            &unclosed_fence,
        ] {
            let (plain, ents) = parse_entities(md, ParseMode::Markdown).unwrap();
            assert_eq!(plain, *md);
            assert!(ents.is_empty());
        }

        let (fence_plain, fence_ents) =
            parse_entities(&many_same_line_fences, ParseMode::Markdown).unwrap();
        assert_eq!(fence_plain, format!("{}\nhello", "a ".repeat(3_000)));
        assert_eq!(fence_ents.len(), 1_500);

        let (bold_plain, bold_ents) = parse_entities(&unclosed_bold, ParseMode::Markdown).unwrap();
        assert_eq!(bold_plain, format!("**{}", "x** ".repeat(2_000)));
        assert!(bold_ents.iter().all(|e| e.kind == EntityKind::Code));

        let (paired_plain, paired_ents) =
            parse_entities(&paired_bold, ParseMode::Markdown).unwrap();
        assert_eq!(paired_plain, "a a ".repeat(2_000));
        assert_eq!(paired_ents.len(), 2_000);

        assert!(
            start.elapsed() < std::time::Duration::from_millis(500),
            "linear parser took {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn html_rejects_data_href_control_urls_and_isolates_code_pre_blocks() {
        let (plain_attr, ents_attr) = parse_entities(
            r#"<a data-href="https://evil.test" href="https://good.test">link</a> <a title="href='https://trap.test'">nohref</a>"#,
            ParseMode::Html,
        )
        .unwrap();
        assert_eq!(
            plain_attr,
            "link <a title=\"href='https://trap.test'\">nohref</a>"
        );
        assert_eq!(ents_attr.len(), 1);
        assert_eq!(
            ents_attr[0].kind,
            EntityKind::TextUrl {
                url: "https://good.test".to_string()
            }
        );

        let (plain_ctrl, ents_ctrl) = parse_entities(
            "<a href=\"https://good.test/\x07bad\">bad</a> [md](https://\n)",
            ParseMode::Html,
        )
        .unwrap();
        assert_eq!(
            plain_ctrl,
            "<a href=\"https://good.test/\x07bad\">bad</a> [md](https://\n)"
        );
        assert!(ents_ctrl.is_empty());

        let (plain_empty, ents_empty) =
            parse_entities("[x](https://) <a href=\"tg://\">y</a>", ParseMode::Html).unwrap();
        assert_eq!(plain_empty, "[x](https://) <a href=\"tg://\">y</a>");
        assert!(ents_empty.is_empty());
        assert!(
            parse_entities("[x](https://)", ParseMode::Markdown)
                .unwrap()
                .1
                .is_empty()
        );

        let (plain_code, ents_code) = parse_entities(
            "<b><code><b></code>hi</b> <pre><code class=\"language-rust\"><b>fn</b></code></pre>",
            ParseMode::Html,
        )
        .unwrap();
        assert_eq!(plain_code, "<b>hi <b>fn</b>");
        assert!(ents_code.contains(&MessageEntity {
            offset: 0,
            length: utf16_len("<b>hi"),
            kind: EntityKind::Bold,
        }));
        assert!(ents_code.contains(&MessageEntity {
            offset: utf16_len("<b>hi "),
            length: utf16_len("<b>fn</b>"),
            kind: EntityKind::Pre {
                language: Some("rust".to_string())
            },
        }));

        let (plain_multi, ents_multi) = parse_entities(
            "<pre><code>one</code>mid<code>two</code></pre>",
            ParseMode::Html,
        )
        .unwrap();
        assert_eq!(plain_multi, "<code>one</code>mid<code>two</code>");
        assert_eq!(
            ents_multi,
            vec![MessageEntity {
                offset: 0,
                length: utf16_len("<code>one</code>mid<code>two</code>"),
                kind: EntityKind::Pre { language: None },
            }]
        );
    }

    #[test]
    fn html_overlapping_malformed_pre_code_does_not_suppress_subsequent_tags() {
        let (plain, ents) =
            parse_entities("<pre><code>foo</pre></code><b>bar</b>", ParseMode::Html).unwrap();
        assert_eq!(plain, "<code>foo</code>bar");
        assert!(ents.contains(&MessageEntity {
            offset: 0,
            length: utf16_len("<code>foo"),
            kind: EntityKind::Pre { language: None },
        }));
        assert!(ents.contains(&MessageEntity {
            offset: utf16_len("<code>foo</code>"),
            length: utf16_len("bar"),
            kind: EntityKind::Bold,
        }));

        let (plain_unclosed, ents_unclosed) = parse_entities(
            "<pre><code>foo</pre></code><b>bar</b><code>unclosed",
            ParseMode::Html,
        )
        .unwrap();
        assert_eq!(plain_unclosed, "<code>foo</code>bar<code>unclosed");
        assert!(ents_unclosed.contains(&MessageEntity {
            offset: utf16_len("<code>foo</code>"),
            length: utf16_len("bar"),
            kind: EntityKind::Bold,
        }));

        let (plain_split, ents_split) =
            parse_entities("<pre><code>a</pre><b>bold</b></code>", ParseMode::Html).unwrap();
        assert_eq!(plain_split, "<code>abold</code>");
        assert!(ents_split.contains(&MessageEntity {
            offset: utf16_len("<code>a"),
            length: utf16_len("bold"),
            kind: EntityKind::Bold,
        }));
    }
}
