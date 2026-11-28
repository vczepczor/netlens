//! Report export (M6): one [`Report`] built from the database, rendered as
//! JSON, CSV or HTML (PDF = the HTML printed by the desktop app). Building
//! a report only reads the database – it never touches the network.

pub mod build;
pub mod csv;
pub mod html;
pub mod model;
pub mod texts;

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
}

impl ReportError {
    pub fn code(&self) -> &'static str {
        match self {
            ReportError::NotFound(_) => "report.not_found",
            ReportError::NoScan => "report.no_scan",
            ReportError::Running(_) => "report.scan_running",
            ReportError::Render(_) => "report.render",
        }
    }
}

/// The report as pretty-printed JSON (UTF-8, no byte order mark).
pub fn render_json(report: &Report) -> Result<String, ReportError> {
    serde_json::to_string_pretty(report).map_err(|e| ReportError::Render(e.to_string()))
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
}
