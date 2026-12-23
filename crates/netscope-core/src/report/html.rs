//! HTML report: one self-contained file (inline CSS, no scripts, no external
//! resources) rendered from `templates/report.html`. The same file is
//! printed to PDF.
//!
//! Every value is HTML-escaped: banners, HTTP titles and certificate fields
//! are written by the scanned devices and must never become markup.

use std::collections::HashMap;

use minijinja::value::Serde;
use minijinja::{AutoEscape, Environment, UndefinedBehavior, context};

use super::ReportError;
use super::model::{Report, ReportLanguage};
use super::texts::{self, pick};
use crate::scheduler::format_local_ms;
use crate::security::SECURITY_RULES;

static TEMPLATE: &str = include_str!("../../templates/report.html");
const TEMPLATE_NAME: &str = "report.html";

fn date_pattern(language: ReportLanguage) -> &'static str {
    match language {
        ReportLanguage::Cs => "%-d. %-m. %Y %H:%M",
        ReportLanguage::En => "%Y-%m-%d %H:%M",
    }
}

/// `1.5` → `1,5` in Czech, `1.5` in English; empty for missing values.
fn format_decimal(value: Option<f64>, language: ReportLanguage) -> String {
    let Some(v) = value.filter(|v| v.is_finite()) else {
        return "—".to_owned();
    };
    let s = format!("{v:.1}");
    match language {
        ReportLanguage::Cs => s.replace('.', ","),
        ReportLanguage::En => s,
    }
}

/// `6 s`, `2 min 05 s`, `1 h 02 min`.
fn format_duration(ms: f64) -> String {
    let total = (ms / 1000.0).round().max(0.0) as u64;
    let (h, m, s) = (total / 3600, (total % 3600) / 60, total % 60);
    if h > 0 {
        format!("{h} h {m:02} min")
    } else if m > 0 {
        format!("{m} min {s:02} s")
    } else {
        format!("{s} s")
    }
}

fn environment(language: ReportLanguage) -> Result<Environment<'static>, ReportError> {
    let mut env = Environment::new();
    // Always escape, whatever the template is called.
    env.set_auto_escape_callback(|_| AutoEscape::Html);
    // A misspelt label or field fails the render (and the tests) instead of
    // silently printing nothing; `{% if missing %}` is still allowed.
    env.set_undefined_behavior(UndefinedBehavior::SemiStrict);
    env.add_filter("datetime", move |ms: Option<f64>| -> String {
        ms.and_then(|ms| format_local_ms(ms, date_pattern(language)))
            .unwrap_or_else(|| "—".to_owned())
    });
    env.add_filter("num", move |value: Option<f64>| -> String {
        format_decimal(value, language)
    });
    env.add_template(TEMPLATE_NAME, TEMPLATE)
        .map_err(|e| ReportError::Render(e.to_string()))?;
    Ok(env)
}

/// Render `report` as a standalone HTML document.
pub fn render(report: &Report) -> Result<String, ReportError> {
    let language = report.options.language;
    let env = environment(language)?;
    let template = env
        .get_template(TEMPLATE_NAME)
        .map_err(|e| ReportError::Render(e.to_string()))?;

    let rule_titles: HashMap<String, String> = SECURITY_RULES
        .catalog()
        .into_iter()
        .map(|r| (r.id, pick(&r.title, language).to_owned()))
        .collect();
    let host_names: HashMap<&str, &str> = report
        .hosts
        .iter()
        .filter_map(|h| h.name.as_deref().map(|n| (h.ip.as_str(), n)))
        .collect();
    let duration = report
        .scan
        .record
        .finished_ms
        .map(|end| format_duration(end - report.scan.record.started_ms));

    template
        .render(context! {
            report => Serde(report),
            t => Serde(&texts::all(language)),
            lang => language.code(),
            rule_titles => Serde(&rule_titles),
            host_names => Serde(&host_names),
            duration => duration,
        })
        .map_err(|e| ReportError::Render(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::portscan::PortService;
    use crate::report::build::build;
    use crate::report::build::tests::{finding, sample_store};
    use crate::report::model::ReportOptions;
    use crate::security::Severity;
    use crate::store::ScanStatus;

    #[tokio::test]
    async fn renders_a_port_scan_report_in_both_languages() {
        let (store, _, _) = sample_store().await;
        for (language, title) in [
            (ReportLanguage::Cs, "Report o zabezpečení sítě"),
            (ReportLanguage::En, "Network security report"),
        ] {
            let mut options = ReportOptions::new(language);
            options.include_inactive_findings = true;
            let report = build(&store, &options).await.unwrap();
            let html = render(&report).unwrap();
            assert!(html.starts_with("<!doctype html>"));
            assert!(html.contains(&format!("<html lang=\"{}\">", language.code())));
            assert!(html.contains(title), "{language:?}");
            let telnet = SECURITY_RULES.get("telnet-open").unwrap();
            assert!(html.contains(pick(&telnet.title, language)));
            assert!(html.contains("router.lan"));
            assert!(html.contains("3c:bb:cc:11:22:33"));
            assert!(html.contains("OpenSSH 9.6"));
        }
    }

    #[tokio::test]
    async fn shows_udp_services_and_their_facts() {
        let (store, _, ports) = sample_store().await;
        let mut ntp = PortService::open("192.168.1.1", 123, 2.0);
        ntp.protocol = "udp".into();
        ntp.service.name = Some("ntp".into());
        let mut info = crate::portscan::udp::UdpInfo::default();
        info.fact("ntp.stratum", "2");
        ntp.udp = Some(info);
        store.save_service(ports, &ntp).await.unwrap();

        let mut options = ReportOptions::new(ReportLanguage::En);
        options.scan_id = Some(ports);
        let report = build(&store, &options).await.unwrap();
        assert_eq!(report.hosts[0].open_ports, [22, 23]);
        assert_eq!(report.hosts[0].open_udp_ports, [123]);
        let html = render(&report).unwrap();
        assert!(html.contains("22, 23, 123/udp"));
        assert!(html.contains("123/udp"));
        assert!(html.contains("Stratum (distance from a reference clock): 2"));

        // Facts are what the device told about itself: left out with banners.
        options.include_banners = false;
        let html = render(&build(&store, &options).await.unwrap()).unwrap();
        assert!(html.contains("123/udp"));
        assert!(!html.contains("Stratum"));
    }

    #[tokio::test]
    async fn shows_the_starttls_offer() {
        let (store, _, ports) = sample_store().await;
        for (port, offered) in [(25, false), (143, true)] {
            let mut mail = PortService::open("192.168.1.1", port, 2.0);
            mail.starttls = Some(crate::portscan::StartTlsInfo {
                protocol: crate::portscan::StartTlsProtocol::Smtp,
                offered,
                plain_login: None,
            });
            store.save_service(ports, &mail).await.unwrap();
        }
        let options = ReportOptions::new(ReportLanguage::En);
        let html = render(&build(&store, &options).await.unwrap()).unwrap();
        assert!(html.contains("via STARTTLS (starts unencrypted)"));
        assert!(html.contains("STARTTLS not offered"));
    }

    #[tokio::test]
    async fn device_data_is_escaped_never_markup() {
        let (store, _, _) = sample_store().await;
        // A hostile device answers with markup in its banner, HTTP title
        // and a finding's evidence.
        let scan = store
            .begin_scan("ports", "192.168.1.1", "standard", r#"{"identify":true}"#)
            .await
            .unwrap();
        let mut svc = PortService::open("192.168.1.1", 8080, 1.0);
        svc.banner = Some("<script>alert(1)</script>".into());
        svc.http = Some(crate::portscan::HttpInfo {
            status: 200,
            server: None,
            title: Some("\"><img src=x onerror=alert(2)>".into()),
        });
        store.save_service(scan, &svc).await.unwrap();
        let mut f = finding("192.168.1.1", 8080, "telnet-open", Severity::High);
        f.evidence[1].value = "<b onmouseover=alert(3)>hi</b>".into();
        store.save_findings(scan, &[f], None).await.unwrap();
        store
            .finish_scan(scan, ScanStatus::Completed)
            .await
            .unwrap();

        let report = build(&store, &ReportOptions::new(ReportLanguage::En))
            .await
            .unwrap();
        let html = render(&report).unwrap();
        assert!(!html.contains("<script"), "no script element at all");
        assert!(!html.contains("<img"));
        assert!(!html.contains("<b onmouseover"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;&#x2f;script&gt;"));
        assert!(html.contains("&lt;img src=x onerror=alert(2)&gt;"));
    }

    #[tokio::test]
    async fn loads_nothing_from_outside() {
        let (store, _, _) = sample_store().await;
        let report = build(&store, &ReportOptions::new(ReportLanguage::En))
            .await
            .unwrap();
        let html = render(&report).unwrap();
        assert!(html.contains("default-src 'none'"), "own CSP");
        for forbidden in [
            " src=", "<link", "@import", "url(", "<iframe", "<object", "<script",
        ] {
            assert!(!html.contains(forbidden), "{forbidden}");
        }
    }

    #[tokio::test]
    async fn renders_a_discovery_report_and_notes() {
        let (store, discovery, _) = sample_store().await;
        let mut options = ReportOptions::new(ReportLanguage::Cs);
        options.scan_id = Some(discovery);
        options.redact_mac = true;
        let report = build(&store, &options).await.unwrap();
        let html = render(&report).unwrap();
        assert!(html.contains("Přehled zařízení v síti"));
        assert!(html.contains("3c:bb:cc:xx:xx:xx"));
        assert!(html.contains("1,5"), "Czech decimal comma for latency");
        assert!(html.contains("MAC adresy jsou zkráceny"));
        assert!(
            !html.contains("Otevřené porty a služby"),
            "no services section"
        );
    }

    #[tokio::test]
    async fn renders_changes_since_the_previous_scan() {
        let (store, _, first) = sample_store().await;
        let second = store
            .begin_scan("ports", "192.168.1.1", "standard", r#"{"identify":true}"#)
            .await
            .unwrap();
        store
            .save_service(second, &PortService::open("192.168.1.1", 443, 1.0))
            .await
            .unwrap();
        store
            .finish_scan(second, ScanStatus::Completed)
            .await
            .unwrap();
        let report = build(&store, &ReportOptions::new(ReportLanguage::En))
            .await
            .unwrap();
        let html = render(&report).unwrap();
        assert!(html.contains(&format!("Compared with scan no. {first} from")));
        assert!(html.contains("Newly open ports (1)"));
        assert!(html.contains("192.168.1.1:443/tcp"));
    }

    #[test]
    fn formats_durations_and_decimals() {
        assert_eq!(format_duration(6_400.0), "6 s");
        assert_eq!(format_duration(125_000.0), "2 min 05 s");
        assert_eq!(format_duration(3_720_000.0), "1 h 02 min");
        assert_eq!(format_decimal(Some(1.26), ReportLanguage::En), "1.3");
        assert_eq!(format_decimal(Some(2.5), ReportLanguage::Cs), "2,5");
        assert_eq!(format_decimal(None, ReportLanguage::Cs), "—");
    }
}
