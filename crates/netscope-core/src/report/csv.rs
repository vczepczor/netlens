//! CSV export: one table per file (devices, services or findings).
//!
//! Written for spreadsheets: UTF-8 with a byte order mark (Excel otherwise
//! guesses the encoding and breaks diacritics), `;` as the separator for
//! Czech (Czech Excel uses `,` as the decimal mark), `,` for English, CRLF
//! line ends (RFC 4180). Text cells are protected against formula
//! injection: a banner like `=HYPERLINK(...)` must not become a formula.

use super::model::{CsvDataset, Report, ReportLanguage};
use super::texts::{label, text};
use crate::scheduler::format_local_ms;

const BOM: char = '\u{FEFF}';

/// Builds a CSV document cell by cell.
struct CsvWriter {
    out: String,
    separator: char,
    decimal_comma: bool,
    row_started: bool,
}

impl CsvWriter {
    fn new(language: ReportLanguage) -> Self {
        let cs = language == ReportLanguage::Cs;
        let mut out = String::new();
        out.push(BOM);
        Self {
            out,
            separator: if cs { ';' } else { ',' },
            decimal_comma: cs,
            row_started: false,
        }
    }

    fn raw_cell(&mut self, value: &str) {
        if self.row_started {
            self.out.push(self.separator);
        }
        self.row_started = true;
        let needs_quotes = value.contains([self.separator, '"']);
        if needs_quotes {
            self.out.push('"');
            self.out.push_str(&value.replace('"', "\"\""));
            self.out.push('"');
        } else {
            self.out.push_str(value);
        }
    }

    /// A text cell: control characters become spaces (one line per row),
    /// and a leading `= + - @` is neutralised with an apostrophe.
    fn text(&mut self, value: &str) {
        let clean: String = value
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        let clean = clean.trim();
        if clean.starts_with(['=', '+', '-', '@']) {
            self.raw_cell(&format!("'{clean}"));
        } else {
            self.raw_cell(clean);
        }
    }

    fn opt_text(&mut self, value: Option<&str>) {
        self.text(value.unwrap_or_default());
    }

    /// A number written as-is (never a formula).
    fn int(&mut self, value: impl Into<i64>) {
        self.raw_cell(&value.into().to_string());
    }

    fn opt_int(&mut self, value: Option<impl Into<i64>>) {
        match value {
            Some(v) => self.int(v),
            None => self.raw_cell(""),
        }
    }

    fn decimal(&mut self, value: Option<f64>) {
        let Some(v) = value.filter(|v| v.is_finite()) else {
            self.raw_cell("");
            return;
        };
        let s = format!("{v:.1}");
        let s = if self.decimal_comma {
            s.replace('.', ",")
        } else {
            s
        };
        self.raw_cell(&s);
    }

    fn time(&mut self, ms: Option<f64>) {
        let s = ms
            .and_then(|ms| format_local_ms(ms, "%Y-%m-%d %H:%M"))
            .unwrap_or_default();
        self.raw_cell(&s);
    }

    fn end_row(&mut self) {
        self.out.push_str("\r\n");
        self.row_started = false;
    }

    fn header(&mut self, language: ReportLanguage, keys: &[&str]) {
        for key in keys {
            self.text(&text(language, &format!("col.{key}")));
        }
        self.end_row();
    }
}

/// Render one table of `report` as CSV.
pub fn render(report: &Report, dataset: CsvDataset) -> String {
    let lang = report.options.language;
    let mut w = CsvWriter::new(lang);
    match dataset {
        CsvDataset::Devices => devices(report, &mut w),
        CsvDataset::Services => services(report, &mut w),
        CsvDataset::Findings => findings(report, &mut w),
    }
    w.out
}

fn yes_no(lang: ReportLanguage, value: bool) -> String {
    text(lang, if value { "yes" } else { "no" })
}

fn devices(report: &Report, w: &mut CsvWriter) {
    let lang = report.options.language;
    w.header(
        lang,
        &[
            "ip",
            "name",
            "mac",
            "vendor",
            "randomMac",
            "sources",
            "latencyMs",
            "openPorts",
            "riskScore",
            "riskLevel",
            "firstSeen",
            "lastSeen",
        ],
    );
    for h in &report.hosts {
        w.text(&h.ip);
        w.opt_text(h.name.as_deref());
        w.opt_text(h.mac.as_deref());
        w.opt_text(h.vendor.as_deref());
        w.text(&yes_no(lang, h.random_mac));
        let sources: Vec<String> = h.sources.iter().map(|s| label(lang, "source", s)).collect();
        w.text(&sources.join(", "));
        w.decimal(h.latency_ms);
        let ports: Vec<String> = h
            .open_ports
            .iter()
            .map(u16::to_string)
            .chain(h.open_udp_ports.iter().map(|p| format!("{p}/udp")))
            .collect();
        w.text(&ports.join(" "));
        w.opt_int(h.risk.as_ref().map(|r| r.score));
        w.opt_text(
            h.risk
                .as_ref()
                .map(|r| label(lang, "riskLevel", &r.level))
                .as_deref(),
        );
        w.time(h.first_seen_ms);
        w.time(h.last_seen_ms);
        w.end_row();
    }
}

fn services(report: &Report, w: &mut CsvWriter) {
    let lang = report.options.language;
    let mut columns = vec![
        "ip",
        "name",
        "port",
        "protocol",
        "service",
        "product",
        "version",
        "confidence",
        "httpStatus",
        "httpTitle",
        "tlsVersion",
        "legacyTls",
        "certSubject",
        "certIssuer",
        "certNotAfter",
        "certTrust",
        "startTls",
        "ftpAnonymous",
    ];
    let banners = report.options.include_banners;
    if banners {
        columns.push("banner");
    }
    w.header(lang, &columns);
    for s in &report.services {
        let name = report
            .hosts
            .iter()
            .find(|h| h.ip == s.ip)
            .and_then(|h| h.name.as_deref());
        w.text(&s.ip);
        w.opt_text(name);
        w.int(s.port);
        w.text(&s.protocol);
        w.opt_text(s.service.name.as_deref());
        w.opt_text(s.service.product.as_deref());
        w.opt_text(s.service.version.as_deref());
        w.text(&label(lang, "confidence", &s.service.confidence));
        w.opt_int(s.http.as_ref().map(|h| h.status));
        w.opt_text(s.http.as_ref().and_then(|h| h.title.as_deref()));
        let tls = s.tls.as_ref();
        w.opt_text(tls.map(|t| t.version.as_str()));
        w.text(
            &tls.map(|t| t.legacy_versions.join(", "))
                .unwrap_or_default(),
        );
        let cert = tls.and_then(|t| t.certificate.as_ref());
        w.opt_text(cert.map(|c| c.subject.as_str()));
        w.opt_text(cert.map(|c| c.issuer.as_str()));
        w.time(cert.map(|c| c.not_after_ms));
        w.opt_text(
            tls.map(|t| match &t.trust_problem {
                Some(p) => label(lang, "trust", p),
                None => text(lang, "trust.ok"),
            })
            .as_deref(),
        );
        w.opt_text(
            s.starttls
                .as_ref()
                .map(|t| yes_no(lang, t.offered))
                .as_deref(),
        );
        w.opt_text(s.ftp.as_ref().map(|f| yes_no(lang, f.anonymous)).as_deref());
        if banners {
            w.opt_text(s.banner.as_deref());
        }
        w.end_row();
    }
}

fn findings(report: &Report, w: &mut CsvWriter) {
    let lang = report.options.language;
    w.header(
        lang,
        &[
            "severity",
            "finding",
            "ip",
            "port",
            "confidence",
            "status",
            "kev",
            "cves",
            "evidence",
            "remediation",
            "firstSeen",
            "lastSeen",
        ],
    );
    for rf in &report.findings {
        let f = &rf.finding;
        w.text(&label(lang, "severity", &f.severity));
        w.text(&rf.title);
        w.text(&f.host_ip);
        w.opt_int(f.port);
        w.text(&label(lang, "confidence", &f.confidence));
        w.text(&label(lang, "status", &f.status));
        w.text(&yes_no(lang, f.kev));
        w.text(&f.cve_ids.join(" "));
        let evidence: Vec<String> = f
            .evidence
            .iter()
            .map(|e| format!("{}: {}", label(lang, "evidence", &e.key), e.value))
            .collect();
        w.text(&evidence.join(" | "));
        w.text(&rf.remediation);
        w.time(f.first_seen_ms);
        w.time(f.last_seen_ms);
        w.end_row();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::build::build;
    use crate::report::build::tests::sample_store;
    use crate::report::model::ReportOptions;

    fn rows(csv: &str) -> Vec<&str> {
        csv.trim_start_matches(BOM).split("\r\n").collect()
    }

    #[test]
    fn quotes_and_neutralises_cells() {
        let mut w = CsvWriter::new(ReportLanguage::En);
        w.text("plain");
        w.text("a,b");
        w.text("say \"hi\"");
        w.text("=HYPERLINK(\"http://x\")");
        w.text("+1");
        w.text("@SUM(A1)");
        w.text("line\r\nbreak");
        w.int(-5);
        w.end_row();
        assert_eq!(
            rows(&w.out)[0],
            "plain,\"a,b\",\"say \"\"hi\"\"\",\"'=HYPERLINK(\"\"http://x\"\")\",'+1,'@SUM(A1),line  break,-5"
        );
        assert!(w.out.starts_with(BOM));
    }

    #[test]
    fn czech_uses_semicolons_and_decimal_commas() {
        let mut w = CsvWriter::new(ReportLanguage::Cs);
        w.text("a;b");
        w.decimal(Some(1.5));
        w.decimal(None);
        w.end_row();
        assert_eq!(rows(&w.out)[0], "\"a;b\";1,5;");
    }

    #[tokio::test]
    async fn renders_all_three_tables() {
        let (store, _, _) = sample_store().await;
        let mut options = ReportOptions::new(ReportLanguage::En);
        options.include_inactive_findings = true;
        let report = build(&store, &options).await.unwrap();

        let devices = render(&report, CsvDataset::Devices);
        let lines = rows(&devices);
        assert!(lines[0].starts_with("IP address,Name,MAC address"));
        assert!(lines[1].starts_with("192.168.1.1,router.lan,3c:bb:cc:11:22:33,Example Corp,no"));
        assert!(lines[1].contains(",22 23,"));

        let services = render(&report, CsvDataset::Services);
        let lines = rows(&services);
        assert!(lines[0].ends_with(",Service greeting"));
        assert!(lines[1].starts_with("192.168.1.1,router.lan,22,tcp,ssh,OpenSSH,9.6,"));
        assert!(lines[2].ends_with(",secret-host login:"));

        let findings = render(&report, CsvDataset::Findings);
        let lines = rows(&findings);
        // Header, two findings, trailing empty string after the last CRLF.
        assert_eq!(lines.len(), 4);
        assert!(lines[1].starts_with("High,"));
        assert!(lines[1].contains("Service greeting: secret-host ready"));
        assert!(lines[2].contains(",Ignored,"));
    }

    #[tokio::test]
    async fn starttls_and_anonymous_ftp_have_columns() {
        let (store, _, ports) = sample_store().await;
        let mut ftp = crate::portscan::PortService::open("192.168.1.1", 21, 1.0);
        ftp.starttls = Some(crate::portscan::StartTlsInfo {
            protocol: crate::portscan::StartTlsProtocol::Ftp,
            offered: true,
            plain_login: None,
        });
        ftp.ftp = Some(crate::portscan::FtpInfo { anonymous: false });
        store.save_service(ports, &ftp).await.unwrap();
        let mut options = ReportOptions::new(ReportLanguage::En);
        options.include_banners = false;
        let report = build(&store, &options).await.unwrap();
        let csv = render(&report, CsvDataset::Services);
        let lines = rows(&csv);
        assert!(lines[0].ends_with(",STARTTLS,Anonymous FTP"));
        assert!(
            lines
                .iter()
                .any(|l| l.contains(",21,") && l.ends_with(",yes,no"))
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains(",22,") && l.ends_with(",,"))
        );
    }

    #[tokio::test]
    async fn banners_can_be_left_out() {
        let (store, _, _) = sample_store().await;
        let mut options = ReportOptions::new(ReportLanguage::Cs);
        options.include_banners = false;
        let report = build(&store, &options).await.unwrap();
        for dataset in [CsvDataset::Services, CsvDataset::Findings] {
            let csv = render(&report, dataset);
            assert!(!csv.contains("secret-host"), "{dataset:?}: {csv}");
        }
        assert!(
            rows(&render(&report, CsvDataset::Services))[0].starts_with("IP adresa;Název;Port")
        );
    }
}
