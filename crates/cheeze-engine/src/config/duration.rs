use std::time::Duration;

pub(crate) fn parse_duration(value: &str) -> Option<Duration> {
    let mut rest = value.strip_prefix('+').unwrap_or(value);
    if rest == "0" {
        return Some(Duration::ZERO);
    }
    if rest.is_empty() {
        return None;
    }
    let mut seconds = 0.0;
    while !rest.is_empty() {
        let (amount, unit_and_rest) = rest.split_at(
            rest.find(|c: char| !c.is_ascii_digit() && c != '.')
                .unwrap_or(rest.len()),
        );
        let (unit, tail) = unit_and_rest.split_at(
            unit_and_rest
                .find(|c: char| c.is_ascii_digit() || c == '.')
                .unwrap_or(unit_and_rest.len()),
        );
        let multiplier = match unit {
            "h" => 3600.0,
            "m" => 60.0,
            "s" => 1.0,
            "ms" => 1e-3,
            "us" | "µs" | "μs" => 1e-6,
            "ns" => 1e-9,
            _ => return None,
        };
        seconds += amount.parse::<f64>().ok()? * multiplier;
        rest = tail;
    }
    let duration = Duration::try_from_secs_f64(seconds).ok()?;
    if duration.as_nanos() > i64::MAX as u128 {
        return None;
    }
    Some(duration)
}
