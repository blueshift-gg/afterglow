//! Minimal Prometheus text-format parser: `name{label="v",...} value`.
//! Comments, `# HELP`/`# TYPE` lines and timestamps are ignored.

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub struct Sample {
    pub name: String,
    pub labels: BTreeMap<String, String>,
    pub value: f64,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Metrics {
    pub samples: Vec<Sample>,
}

/// Parse `{a="x",b="y"}` starting after the `{`. Returns the labels and the
/// rest of the line after the closing `}`.
fn parse_labels(s: &str) -> Option<(BTreeMap<String, String>, &str)> {
    let mut labels = BTreeMap::new();
    let mut rest = s;
    loop {
        rest = rest.trim_start_matches([' ', ',']);
        if let Some(r) = rest.strip_prefix('}') {
            return Some((labels, r));
        }
        let eq = rest.find('=')?;
        let key = rest[..eq].trim().to_string();
        rest = rest[eq + 1..].trim_start().strip_prefix('"')?;
        let mut value = String::new();
        let mut chars = rest.char_indices();
        let end = loop {
            let (i, c) = chars.next()?;
            match c {
                '"' => break i,
                '\\' => match chars.next()?.1 {
                    'n' => value.push('\n'),
                    other => value.push(other),
                },
                c => value.push(c),
            }
        };
        labels.insert(key, value);
        rest = &rest[end + 1..];
    }
}

fn parse_value(s: &str) -> Option<f64> {
    match s {
        "+Inf" | "Inf" => Some(f64::INFINITY),
        "-Inf" => Some(f64::NEG_INFINITY),
        "NaN" => Some(f64::NAN),
        s => s.parse().ok(),
    }
}

pub fn parse(text: &str) -> Metrics {
    let mut samples = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let name_end = line.find(['{', ' ', '\t']).unwrap_or(line.len());
        let name = &line[..name_end];
        let (labels, rest) = if line[name_end..].starts_with('{') {
            match parse_labels(&line[name_end + 1..]) {
                Some(x) => x,
                None => continue,
            }
        } else {
            (BTreeMap::new(), &line[name_end..])
        };
        let Some(value) = rest.split_whitespace().next().and_then(parse_value) else {
            continue;
        };
        samples.push(Sample {
            name: name.to_string(),
            labels,
            value,
        });
    }
    Metrics { samples }
}

impl Metrics {
    /// The sample named `name` whose labels are exactly `labels`.
    pub fn get(&self, name: &str, labels: &[(&str, &str)]) -> Option<f64> {
        self.samples
            .iter()
            .find(|s| {
                s.name == name
                    && s.labels.len() == labels.len()
                    && labels
                        .iter()
                        .all(|(k, v)| s.labels.get(*k).is_some_and(|x| x == v))
            })
            .map(|s| s.value)
    }

    /// Values of `name` keyed by `label` (samples without it are skipped;
    /// samples sharing a value are summed).
    pub fn by_label(&self, name: &str, label: &str) -> BTreeMap<String, f64> {
        let mut out = BTreeMap::new();
        for s in self.samples.iter().filter(|s| s.name == name) {
            if let Some(v) = s.labels.get(label) {
                *out.entry(v.clone()).or_insert(0.0) += s.value;
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = r#"# HELP afterglow_pending_rows pending
# TYPE afterglow_pending_rows gauge
afterglow_pending_rows 12
afterglow_attestations_enqueued_total 2500
afterglow_attestations_rejected_total{reason="busy"} 3
afterglow_attestations_rejected_total{reason="rate_limited"} 4 1700000000000
afterglow_bundle_uploads_total{result="created",x="a \"q\" \\ b"} 7
weird{a="1",} +Inf
nan_metric NaN
broken{a="1" 5
afterglow_attestations_rejected_total{reason="busy",shard="2"} 1
"#;

    #[test]
    fn parses_names_labels_values() {
        let m = parse(TEXT);
        assert_eq!(m.get("afterglow_pending_rows", &[]), Some(12.0));
        assert_eq!(
            m.get("afterglow_attestations_enqueued_total", &[]),
            Some(2500.0)
        );
        assert_eq!(
            m.get(
                "afterglow_attestations_rejected_total",
                &[("reason", "busy")]
            ),
            Some(3.0)
        );
        assert_eq!(
            m.get(
                "afterglow_attestations_rejected_total",
                &[("reason", "rate_limited")]
            ),
            Some(4.0)
        );
        assert_eq!(
            m.get(
                "afterglow_bundle_uploads_total",
                &[("result", "created"), ("x", "a \"q\" \\ b")]
            ),
            Some(7.0)
        );
        assert_eq!(m.get("weird", &[("a", "1")]), Some(f64::INFINITY));
        assert!(m.get("nan_metric", &[]).unwrap().is_nan());
        assert_eq!(m.get("broken", &[("a", "1")]), None);
        assert_eq!(m.get("afterglow_pending_rows", &[("x", "y")]), None);
        assert_eq!(m.get("missing", &[]), None);
        let by = m.by_label("afterglow_attestations_rejected_total", "reason");
        assert_eq!(by.get("busy"), Some(&4.0));
        assert_eq!(by.get("rate_limited"), Some(&4.0));
        assert_eq!(by.len(), 2);
    }

    #[test]
    fn empty_and_garbage() {
        assert!(parse("").samples.is_empty());
        assert!(parse("# only comments\n\n   \n").samples.is_empty());
        assert!(parse("name not_a_number\n").samples.is_empty());
    }
}
