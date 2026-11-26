//! Formatting and time helpers.

use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Bytes/second → "1.23 MB/s".
pub fn fmt_rate(bytes_per_sec: u64) -> String {
    format!("{}/s", fmt_bytes(bytes_per_sec))
}

pub fn fmt_bytes(b: u64) -> String {
    const K: f64 = 1024.0;
    let v = b as f64;
    if v < K {
        format!("{b} B")
    } else if v < K * K {
        format!("{:.1} KB", v / K)
    } else if v < K * K * K {
        format!("{:.2} MB", v / (K * K))
    } else {
        format!("{:.2} GB", v / (K * K * K))
    }
}

/// Compact size for dense table cells: "0", "850K", "12.3M", "1.2G".
pub fn fmt_short(b: u64) -> String {
    const K: f64 = 1024.0;
    let v = b as f64;
    if b == 0 {
        "0".to_owned()
    } else if v < K {
        format!("{b}B")
    } else if v < K * K {
        format!("{:.0}K", v / K)
    } else if v < K * K * K {
        format!("{:.1}M", v / (K * K))
    } else {
        format!("{:.1}G", v / (K * K * K))
    }
}

pub fn fmt_ms(v: Option<f32>) -> String {
    match v {
        Some(x) => format!("{x:.0} ms"),
        None => "— ms".to_owned(),
    }
}

pub fn fmt_link_speed(bits_per_sec: u64) -> String {
    if bits_per_sec >= 1_000_000_000 {
        format!("{:.1} Gbps", bits_per_sec as f64 / 1e9)
    } else {
        format!("{} Mbps", bits_per_sec / 1_000_000)
    }
}

/// Seconds to add to UTC to get local time (Win32 time-zone info; 0 on failure).
pub fn local_offset_secs() -> i64 {
    use windows_sys::Win32::System::Time::{GetTimeZoneInformation, TIME_ZONE_INFORMATION};
    // SAFETY: `info` is a valid, zero-initialised out-parameter for the call.
    unsafe {
        let mut info: TIME_ZONE_INFORMATION = std::mem::zeroed();
        let id = GetTimeZoneInformation(&mut info);
        let extra = match id {
            1 => info.StandardBias,
            2 => info.DaylightBias,
            _ => 0,
        };
        -((info.Bias + extra) as i64) * 60
    }
}

/// `HH:MM:SS.mmm` in local time.
pub fn fmt_clock(unix_ms: u64, offset_secs: i64) -> String {
    let secs = (unix_ms / 1000) as i64 + offset_secs;
    let day = secs.rem_euclid(86_400);
    format!("{:02}:{:02}:{:02}.{:03}", day / 3600, (day % 3600) / 60, day % 60, unix_ms % 1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_format() {
        assert_eq!(fmt_bytes(512), "512 B");
        assert_eq!(fmt_bytes(1536), "1.5 KB");
        assert_eq!(fmt_bytes(5 * 1024 * 1024), "5.00 MB");
        assert_eq!(fmt_rate(2048), "2.0 KB/s");
    }

    #[test]
    fn clock_format() {
        assert_eq!(fmt_clock(3_723_004, 0), "01:02:03.004");
        assert_eq!(fmt_clock(0, -3600), "23:00:00.000");
    }

    #[test]
    fn link_speed() {
        assert_eq!(fmt_link_speed(1_201_000_000), "1.2 Gbps");
        assert_eq!(fmt_link_speed(150_000_000), "150 Mbps");
    }
}
