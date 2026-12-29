//! Compact, size-bounded encoding for Chitchat gossip key-value payloads.

use serde::{Deserialize, Serialize};

/// Default per-key payload budget keeping individual gossip KV entries compact so
/// multi-key reconciliation deltas stay well below Chitchat's encrypted UDP ceiling.
pub const MAX_KV_PAYLOAD_BYTES: usize = 2048;

/// JSON payload for `alpn:<domain>` gossip keys.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AlpnPayload {
    pub cert_pem: String,
    pub key_pem: String,
}

/// Encodes `(key, count)` pairs into a compact JSON array sorted descending by count,
/// truncating entries so the resulting string does not exceed `max_bytes`
/// (returning `"[]"` if even a single entry exceeds `max_bytes`).
pub fn encode_counts(counts: &[(String, u32)], max_bytes: usize) -> String {
    if counts.is_empty() {
        return "[]".to_string();
    }

    let mut sorted: Vec<(&str, u32)> = counts.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    sorted.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));

    let mut out = String::with_capacity(max_bytes.min(512));
    out.push('[');
    let mut first = true;

    for (key, count) in sorted {
        let entry = match serde_json::to_string(&(key, count)) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let extra_len = entry.len() + usize::from(!first);
        // Reserve 1 byte for closing ']'. Skip oversized single entries rather
        // than aborting so smaller valid entries still fit.
        if out.len() + extra_len + 1 > max_bytes {
            continue;
        }
        if !first {
            out.push(',');
        }
        out.push_str(&entry);
        first = false;
    }

    out.push(']');
    out
}

/// Encodes login-failure `(key, count)` pairs while reserving at least 25% of
/// `max_bytes` specifically for `count == 0` per-IP clear tombstones (`ip#gen`),
/// rotating tombstone order by `rotation_offset` across successive gossip ticks
/// so high-cardinality tombstones never permanently starve one another, and
/// spilling remaining tombstones into any unused active-entry space (R4-12, R5-10).
pub fn encode_login_counts(
    counts: &[(String, u32)],
    max_bytes: usize,
    rotation_offset: usize,
) -> String {
    if counts.is_empty() {
        return "[]".to_string();
    }
    let mut active: Vec<(&str, u32)> = counts
        .iter()
        .filter(|(_, c)| *c > 0)
        .map(|(k, v)| (k.as_str(), *v))
        .collect();
    let mut tombstones: Vec<(&str, u32)> = counts
        .iter()
        .filter(|(_, c)| *c == 0)
        .map(|(k, v)| (k.as_str(), *v))
        .collect();
    active.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    tombstones.sort_unstable_by(|a, b| a.0.cmp(b.0));
    if !tombstones.is_empty() {
        let shift = rotation_offset % tombstones.len();
        tombstones.rotate_left(shift);
    }

    let tombstone_budget = if tombstones.is_empty() {
        0
    } else {
        (max_bytes / 4).max(64).min(max_bytes.saturating_sub(2))
    };

    let mut out = String::with_capacity(max_bytes.min(512));
    out.push('[');
    let mut first = true;

    // 1. Pack tombstones first within the reserved tombstone budget (fairly rotated).
    let mut tomb_used = 0usize;
    let mut deferred_tombstones: Vec<(&str, u32)> = Vec::new();
    for (key, count) in tombstones {
        let Ok(entry) = serde_json::to_string(&(key, count)) else {
            continue;
        };
        let extra = entry.len() + usize::from(!first);
        if tomb_used + extra > tombstone_budget || out.len() + extra + 1 > max_bytes {
            deferred_tombstones.push((key, count));
            continue;
        }
        if !first {
            out.push(',');
        }
        out.push_str(&entry);
        tomb_used += extra;
        first = false;
    }

    // 2. Fill the remaining budget with the hottest active failure IPs.
    for (key, count) in active {
        let Ok(entry) = serde_json::to_string(&(key, count)) else {
            continue;
        };
        let extra = entry.len() + usize::from(!first);
        if out.len() + extra + 1 > max_bytes {
            continue;
        }
        if !first {
            out.push(',');
        }
        out.push_str(&entry);
        first = false;
    }

    // 3. Spill any deferred tombstones into unused active-entry space (R5-10).
    for (key, count) in deferred_tombstones {
        let Ok(entry) = serde_json::to_string(&(key, count)) else {
            continue;
        };
        let extra = entry.len() + usize::from(!first);
        if out.len() + extra + 1 > max_bytes {
            continue;
        }
        if !first {
            out.push(',');
        }
        out.push_str(&entry);
        first = false;
    }

    out.push(']');
    out
}

/// Decodes a payload produced by [`encode_counts`] or [`encode_login_counts`].
pub fn decode_counts(payload: &str) -> Result<Vec<(String, u32)>, serde_json::Error> {
    serde_json::from_str(payload)
}

/// Encodes an ALPN challenge certificate pair to JSON.
pub fn encode_alpn(cert_pem: &str, key_pem: &str) -> Result<String, serde_json::Error> {
    serde_json::to_string(&AlpnPayload {
        cert_pem: cert_pem.to_string(),
        key_pem: key_pem.to_string(),
    })
}

/// Decodes an ALPN challenge certificate pair from JSON.
pub fn decode_alpn(payload: &str) -> Result<AlpnPayload, serde_json::Error> {
    serde_json::from_str(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_roundtrip_and_special_chars() {
        let input = vec![
            ("127.0.0.1".to_string(), 3),
            ("hdr:a\tb\n\"c\"".to_string(), 10),
        ];
        let encoded = encode_counts(&input, MAX_KV_PAYLOAD_BYTES);
        let decoded = decode_counts(&encoded).unwrap();
        // Sorted descending by count.
        assert_eq!(decoded[0], ("hdr:a\tb\n\"c\"".to_string(), 10));
        assert_eq!(decoded[1], ("127.0.0.1".to_string(), 3));
    }

    #[test]
    fn counts_truncates_keeping_hottest_within_budget() {
        let input: Vec<(String, u32)> = (0..500)
            .map(|i| (format!("client-key-{i:04}"), i))
            .collect();
        let encoded = encode_counts(&input, 256);
        assert!(encoded.len() <= 256, "len={} > 256", encoded.len());
        let decoded = decode_counts(&encoded).unwrap();
        assert!(!decoded.is_empty());
        assert_eq!(decoded[0].1, 499);
        assert!(decoded.windows(2).all(|w| w[0].1 >= w[1].1));
    }

    #[test]
    fn counts_skips_oversized_entry_without_dropping_remaining_entries() {
        let huge = "x".repeat(500);
        let input = vec![(huge, 100), ("1.2.3.4".to_string(), 10)];
        let encoded = encode_counts(&input, 64);
        assert!(encoded.len() <= 64);
        let decoded = decode_counts(&encoded).unwrap();
        assert_eq!(decoded, vec![("1.2.3.4".to_string(), 10)]);
    }

    #[test]
    fn counts_empty() {
        assert_eq!(encode_counts(&[], 128), "[]");
        assert!(decode_counts("[]").unwrap().is_empty());
    }

    #[test]
    fn alpn_roundtrip() {
        let s = encode_alpn("CERT", "KEY").unwrap();
        let p = decode_alpn(&s).unwrap();
        assert_eq!(p.cert_pem, "CERT");
        assert_eq!(p.key_pem, "KEY");
    }

    #[test]
    fn login_counts_preserves_clear_tombstones_under_saturated_payload() {
        // R4-12: Even when 200 active failure IPs saturate the 2 KiB budget,
        // per-IP reset tombstones (count == 0) must still be transmitted.
        let mut input: Vec<(String, u32)> = (0..200)
            .map(|i| (format!("198.51.100.{}:{}", i / 256, i % 256), 5 + (i % 5)))
            .collect();
        input.push(("203.0.113.9#1".to_string(), 0));
        let encoded = encode_login_counts(&input, MAX_KV_PAYLOAD_BYTES, 0);
        assert!(encoded.len() <= MAX_KV_PAYLOAD_BYTES);
        let decoded = decode_counts(&encoded).unwrap();
        assert!(
            decoded.contains(&("203.0.113.9#1".to_string(), 0)),
            "clear tombstone must survive saturated 2 KiB payload"
        );
        assert!(decoded.iter().any(|(_, c)| *c >= 9));
    }

    #[test]
    fn login_counts_rotates_high_cardinality_tombstones_and_uses_spare_space() {
        // R5-10: When tombstones alone exceed the 25% reserve, rotating across ticks
        // eventually covers every tombstone, and spare active budget accommodates extra clears.
        let mut input: Vec<(String, u32)> = (0..120)
            .map(|i| (format!("198.51.100.{i:03}#1"), 0))
            .collect();
        // Saturate active entries too so we exercise pure 25%-reserve rotation.
        for i in 0..200 {
            input.push((format!("203.0.113.{i:03}"), 7));
        }
        let mut seen = std::collections::HashSet::new();
        for tick in 0..120 {
            let encoded = encode_login_counts(&input, MAX_KV_PAYLOAD_BYTES, tick * 15);
            assert!(encoded.len() <= MAX_KV_PAYLOAD_BYTES);
            for (k, c) in decode_counts(&encoded).unwrap() {
                if c == 0 {
                    seen.insert(k);
                }
            }
            if seen.len() == 120 {
                break;
            }
        }
        assert_eq!(
            seen.len(),
            120,
            "all 120 tombstones must be covered via rotation"
        );

        // With no active entries, deferred tombstones spill into the unused active space.
        let tombstones_only: Vec<(String, u32)> = (0..120)
            .map(|i| (format!("198.51.100.{i:03}#1"), 0))
            .collect();
        let spilled = encode_login_counts(&tombstones_only, MAX_KV_PAYLOAD_BYTES, 0);
        let spilled_count = decode_counts(&spilled).unwrap().len();
        assert!(
            spilled_count > 40,
            "deferred tombstones should spill into unused active space, got {spilled_count}"
        );
    }
}
