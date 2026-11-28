//! PDF export = printing the HTML report.
//!
//! The report is kept in memory and served to a separate window through an
//! own URI scheme (`netscope-report`), so no temporary file is written. The
//! window gets no capabilities (they target `main` only), the page carries
//! no scripts and a strict CSP, navigation away from the report is blocked
//! (reference links open in the system browser) and the content is dropped
//! when the window closes. When the page has loaded, the system print
//! dialog opens – "Save as PDF" / "Microsoft Print to PDF" makes the PDF.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};

use tauri::http::{HeaderValue, Request, Response, StatusCode, header};
use tauri::webview::{NewWindowResponse, PageLoadEvent};
use tauri::{AppHandle, Manager, Url, WebviewUrl, WebviewWindowBuilder, WindowEvent};
use tauri_plugin_opener::OpenerExt;

/// URI scheme the print windows load the report from.
pub const SCHEME: &str = "netscope-report";

/// Host of the scheme where it is served over `http` (Windows, Android).
const SCHEME_HOST: &str = "netscope-report.localhost";

/// Same policy as the report's own `<meta>` CSP, sent as a header too.
const CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src data:";

/// Reports waiting to be shown/printed, by page id.
#[derive(Default)]
pub struct PrintPages {
    next: AtomicU32,
    pages: Mutex<HashMap<u32, String>>,
}

impl PrintPages {
    fn insert(&self, html: String) -> u32 {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut pages) = self.pages.lock() {
            pages.insert(id, html);
        }
        id
    }

    fn get(&self, id: u32) -> Option<String> {
        self.pages.lock().ok().and_then(|p| p.get(&id).cloned())
    }

    fn remove(&self, id: u32) {
        if let Ok(mut pages) = self.pages.lock() {
            pages.remove(&id);
        }
    }
}

/// Address of page `id`. Windows and Android serve custom schemes as
/// `http://<scheme>.localhost`, the other platforms as `<scheme>://localhost`.
fn page_url(id: u32) -> Result<Url, String> {
    let url = if cfg!(any(windows, target_os = "android")) {
        format!("http://{SCHEME_HOST}/{id}")
    } else {
        format!("{SCHEME}://localhost/{id}")
    };
    Url::parse(&url).map_err(|e| e.to_string())
}

/// Is `url` one of our report pages (the only thing a print window shows)?
fn is_report_url(url: &Url) -> bool {
    match url.scheme() {
        "http" => url.host_str() == Some(SCHEME_HOST),
        scheme => scheme == SCHEME,
    }
}

fn response(status: StatusCode, content_type: &'static str, body: Vec<u8>) -> Response<Vec<u8>> {
    let mut res = Response::new(body);
    *res.status_mut() = status;
    let headers = res.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

/// Handler of the `netscope-report` scheme: `/<id>` → the stored report.
pub fn respond(app: &AppHandle, request: &Request<Vec<u8>>) -> Response<Vec<u8>> {
    let page = request
        .uri()
        .path()
        .trim_start_matches('/')
        .parse::<u32>()
        .ok()
        .and_then(|id| app.state::<PrintPages>().get(id));
    match page {
        Some(html) => response(
            StatusCode::OK,
            "text/html; charset=utf-8",
            html.into_bytes(),
        ),
        None => response(
            StatusCode::NOT_FOUND,
            "text/plain; charset=utf-8",
            b"report not found".to_vec(),
        ),
    }
}

/// Show `html` in a new window and open the print dialog once it loaded.
pub fn open(app: &AppHandle, html: String, title: &str) -> Result<(), String> {
    let pages = app.state::<PrintPages>();
    let id = pages.insert(html);
    let url = match page_url(id) {
        Ok(url) => url,
        Err(err) => {
            pages.remove(id);
            return Err(err);
        }
    };

    let opener = app.clone();
    let built = WebviewWindowBuilder::new(
        app,
        format!("report-print-{id}"),
        WebviewUrl::CustomProtocol(url),
    )
    .title(title)
    .inner_size(960.0, 1000.0)
    .min_inner_size(600.0, 400.0)
    .center()
    // Only the report itself; reference links (https) go to the
    // system browser, everything else is blocked.
    .on_navigation(move |url| {
        if is_report_url(url) {
            return true;
        }
        if url.scheme() == "https" {
            let _ = opener.opener().open_url(url.as_str(), None::<&str>);
        }
        false
    })
    .on_new_window(|_, _| NewWindowResponse::Deny)
    .on_page_load(|window, payload| {
        if payload.event() == PageLoadEvent::Finished
            && is_report_url(payload.url())
            && let Err(err) = window.print()
        {
            eprintln!("failed to open the print dialog: {err}");
        }
    })
    .build();

    match built {
        Ok(window) => {
            let handle = app.clone();
            window.on_window_event(move |event| {
                if let WindowEvent::Destroyed = event {
                    handle.state::<PrintPages>().remove(id);
                }
            });
            Ok(())
        }
        Err(err) => {
            pages.remove(id);
            Err(err.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_report_pages_count_as_report_urls() {
        let own = page_url(7).unwrap();
        assert!(is_report_url(&own));
        assert!(is_report_url(
            &Url::parse("netscope-report://localhost/1").unwrap()
        ));
        assert!(is_report_url(
            &Url::parse("http://netscope-report.localhost/1").unwrap()
        ));
        for other in [
            "https://nvd.nist.gov/",
            "http://localhost:1420/",
            "http://netscope-report.localhost.evil.example/1",
            "tauri://localhost/",
            "file:///C:/Windows/win.ini",
        ] {
            assert!(!is_report_url(&Url::parse(other).unwrap()), "{other}");
        }
    }

    #[test]
    fn pages_are_stored_and_dropped() {
        let pages = PrintPages::default();
        let a = pages.insert("<p>a</p>".into());
        let b = pages.insert("<p>b</p>".into());
        assert_ne!(a, b);
        assert_eq!(pages.get(a).as_deref(), Some("<p>a</p>"));
        pages.remove(a);
        assert!(pages.get(a).is_none());
        assert!(pages.get(b).is_some());
    }

    #[test]
    fn responses_carry_a_strict_policy() {
        let res = response(StatusCode::OK, "text/html; charset=utf-8", Vec::new());
        assert_eq!(
            res.headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some(CSP)
        );
        assert_eq!(
            res.headers()
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
    }
}
