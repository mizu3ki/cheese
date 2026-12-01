use super::ParseError;

pub(super) fn normalize(source: &str) -> Result<Vec<u8>, ParseError> {
    let input = source.as_bytes();
    let mut json = input.to_vec();
    let mut cursor = 0;
    let mut previous = None;
    let mut trailing_comma = None;

    while let Some(&byte) = input.get(cursor) {
        let rest = &input[cursor..];
        let comment_end = match byte {
            b'#' => Some(cursor + line_end(rest)),
            b'/' if rest.starts_with(b"//") => Some(cursor + line_end(rest)),
            b'/' if rest.starts_with(b"/*") => Some(block_end(source, cursor)?),
            _ => None,
        };
        if let Some(end) = comment_end {
            // Leave line endings and byte offsets intact for serde_json diagnostics.
            for byte in &mut json[cursor..end] {
                if !matches!(byte, b'\n' | b'\r') {
                    *byte = b' ';
                }
            }
            cursor = end;
            continue;
        }
        if matches!(byte, b' ' | b'\t' | b'\r' | b'\n') {
            cursor += 1;
            continue;
        }

        if let (b']' | b'}', Some(comma)) = (byte, trailing_comma) {
            json[comma] = b' ';
        }
        trailing_comma = match (byte, previous) {
            (b',', Some(b'[' | b'{' | b',' | b':') | None) => None,
            (b',', Some(_)) => Some(cursor),
            _ => None,
        };
        previous = Some(byte);
        cursor = if byte == b'"' {
            normalize_string(input, &mut json, cursor + 1)
        } else {
            cursor + 1
        };
    }
    Ok(json)
}

fn normalize_string(input: &[u8], json: &mut [u8], mut cursor: usize) -> usize {
    while let Some(&byte) = input.get(cursor) {
        match byte {
            b'\\' => cursor = normalize_escape(input, json, cursor),
            b'"' => return cursor + 1,
            _ => cursor += 1,
        }
    }
    input.len()
}

fn normalize_escape(input: &[u8], json: &mut [u8], start: usize) -> usize {
    let Some(unit) = unicode_escape(input, start) else {
        // serde_json reports invalid escapes in the original positions.
        return start + 2;
    };
    let end = start + 6;
    if (0xD800..=0xDBFF).contains(&unit)
        && matches!(unicode_escape(input, end), Some(0xDC00..=0xDFFF))
    {
        return end + 6;
    }
    if (0xD800..=0xDFFF).contains(&unit) {
        // sing-box decodes unpaired surrogates as U+FFFD. Keep the escape width.
        json[start..end].copy_from_slice(br"\ufffd");
    }
    end
}

fn unicode_escape(input: &[u8], start: usize) -> Option<u16> {
    let [b'\\', b'u', digits @ ..] = input.get(start..start + 6)? else {
        return None;
    };
    digits.iter().try_fold(0, |unit, &digit| {
        let digit = char::from(digit).to_digit(16)? as u16;
        Some(unit * 16 + digit)
    })
}

fn line_end(input: &[u8]) -> usize {
    input
        .iter()
        .position(|byte| matches!(byte, b'\n' | b'\r'))
        .unwrap_or(input.len())
}

fn block_end(source: &str, start: usize) -> Result<usize, ParseError> {
    if let Some(length) = source[start + 2..].find("*/") {
        return Ok(start + 2 + length + 2);
    }
    let prefix = &source.as_bytes()[..start];
    let line = prefix.iter().filter(|&&byte| byte == b'\n').count() + 1;
    let line_start = prefix
        .iter()
        .rposition(|&byte| byte == b'\n')
        .map_or(0, |index| index + 1);
    Err(ParseError::UnterminatedBlockComment {
        line,
        column: start - line_start + 1,
    })
}
