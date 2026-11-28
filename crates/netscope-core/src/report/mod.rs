//! Report export (M6): one [`Report`] built from the database, rendered as
//! JSON, CSV or HTML (PDF = the HTML printed by the desktop app). Building
//! a report only reads the database – it never touches the network.

pub mod build;
pub mod csv;
pub mod html;
pub mod model;
pub mod texts;

use serde::{Deserialize, Serialize};
use specta::Type;
use thiserror::Error;

pub use build::{build, redact_mac};
pub use model::{
    CsvDataset, REPORT_FORMAT, REPORT_SCHEMA_VERSION, Report, ReportFinding, ReportHost,
    ReportLanguage, ReportOptions, ReportScan,
};

#[derive(Debug, Error)]
pub enum ReportError {
    #[error("scan {0} does not exist")]
    NotFound(u32),
    #[error("there is no completed port scan to report on")]
    NoScan,
    #[error("scan {0} is still running")]
    Running(u32),
    #[error("report could not be rendered: {0}")]
    Render(String),
    #[error("report could not be saved: {0}")]
    Write(String),
    #[error("report could not be opened: {0}")]
    Open(String),
}

impl ReportError {
    pub fn code(&self) -> &'static str {
        match self {
            ReportError::NotFound(_) => "report.not_found",
            ReportError::NoScan => "report.no_scan",
            ReportError::Running(_) => "report.scan_running",
            ReportError::Render(_) => "report.render",
            ReportError::Write(_) => "report.write",
            ReportError::Open(_) => "report.open",
        }
    }
}

/// File formats a report can be saved as (PDF is printed from HTML by the
/// desktop app).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub enum ReportFormat {
    Html,
    Json,
    Csv,
}

impl ReportFormat {
    pub fn extension(self) -> &'static str {
        match self {
            ReportFormat::Html => "html",
            ReportFormat::Json => "json",
            ReportFormat::Csv => "csv",
        }
    }
}

/// The report as pretty-printed JSON (UTF-8, no byte order mark).
pub fn render_json(report: &Report) -> Result<String, ReportError> {
    serde_json::to_string_pretty(report).map_err(|e| ReportError::Render(e.to_string()))
}

/// Render `report` in `format`; `dataset` picks the table for CSV.
pub fn render(
    report: &Report,
    format: ReportFormat,
    dataset: CsvDataset,
) -> Result<String, ReportError> {
    match format {
        ReportFormat::Html => html::render(report),
        ReportFormat::Json => render_json(report),
        ReportFormat::Csv => Ok(csv::render(report, dataset)),
    }
}

/// Suggested file name, e.g. `netscope-192.168.1.0_24-2026-11-28.html` or
/// `netscope-192.168.1.1-2026-11-28-findings.csv`. Only ASCII letters,
/// digits, `.`, `-` and `_` – safe on every file system.
pub fn file_name(report: &Report, format: ReportFormat, dataset: CsvDataset) -> String {
    let target: String = report
        .scan
        .record
        .target
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(60)
        .collect();
    let date = crate::scheduler::format_local_ms(report.scan.record.started_ms, "%Y-%m-%d")
        .unwrap_or_default();
    let suffix = match format {
        ReportFormat::Csv => format!("-{}", texts::serde_name(&dataset)),
        _ => String::new(),
    };
    format!("netscope-{target}-{date}{suffix}.{}", format.extension())
}

/// Title of the save dialog in the report language.
pub fn save_dialog_title(language: ReportLanguage) -> String {
    texts::text(language, "export.dialogTitle")
}

/// Title of the print (PDF) window: `Tisk reportu – 192.168.1.0/24`.
pub fn print_window_title(report: &Report) -> String {
    format!(
        "{} – {}",
        texts::text(report.options.language, "export.printTitle"),
        report.scan.record.target
    )
}

/// File type name shown in the save dialog's filter.
pub fn file_type_name(language: ReportLanguage, format: ReportFormat) -> String {
    texts::text(language, &format!("export.filter.{}", format.extension()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::build::tests::sample_store;

    #[tokio::test]
    async fn json_identifies_itself_and_keeps_the_structure() {
        let (store, _, ports) = sample_store().await;
        let report = build(&store, &ReportOptions::new(ReportLanguage::En))
            .await
            .unwrap();
        let json = render_json(&report).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["format"], REPORT_FORMAT);
        assert_eq!(value["schemaVersion"], REPORT_SCHEMA_VERSION);
        // Flattened scan record and finding fields.
        assert_eq!(value["scan"]["id"], ports);
        assert_eq!(value["scan"]["kind"], "ports");
        assert_eq!(value["findings"][0]["ruleId"], "telnet-open");
        assert_eq!(value["findings"][0]["severity"], "high");
        assert!(value["findings"][0]["title"].is_string());
        assert_eq!(value["hosts"][0]["openPorts"], serde_json::json!([22, 23]));
        assert_eq!(value["options"]["language"], "en");
    }

    #[tokio::test]
    async fn suggests_safe_file_names() {
        let (store, discovery, _) = sample_store().await;
        let mut options = ReportOptions::new(ReportLanguage::En);
        options.scan_id = Some(discovery);
        let report = build(&store, &options).await.unwrap();
        let name = file_name(&report, ReportFormat::Html, CsvDataset::Findings);
        assert!(name.starts_with("netscope-192.168.1.0_24-20"), "{name}");
        assert!(name.ends_with(".html"));
        let name = file_name(&report, ReportFormat::Csv, CsvDataset::Devices);
        assert!(name.ends_with("-devices.csv"), "{name}");
        assert!(
            name.chars()
                .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
        );
    }

    #[tokio::test]
    async fn renders_every_format() {
        let (store, _, _) = sample_store().await;
        let report = build(&store, &ReportOptions::new(ReportLanguage::Cs))
            .await
            .unwrap();
        for format in [ReportFormat::Html, ReportFormat::Json, ReportFormat::Csv] {
            let out = render(&report, format, CsvDataset::Services).unwrap();
            assert!(!out.is_empty(), "{format:?}");
        }
        assert_eq!(save_dialog_title(ReportLanguage::Cs), "Uložit report");
        assert_eq!(print_window_title(&report), "Tisk reportu – 192.168.1.1");
        assert_eq!(
            file_type_name(ReportLanguage::En, ReportFormat::Csv),
            "CSV table"
        );
    }
}
