//! Opt-in invasive check: does an FTP server let anyone in as `anonymous`?
//!
//! One sign-in attempt with the well-known name (RFC 1635), then `QUIT`. No
//! other name or password is tried and no file is listed, read or written.
//! The caller (`run`) sends this only when the user switched the check on.

use std::net::SocketAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use specta::Type;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use super::starttls::{Dialog, Endpoint, StartTlsProtocol};
use super::tls;

/// Servers often delay the answer to a refused sign-in by a few seconds.
const LOGIN_TIMEOUT: Duration = Duration::from_secs(10);
/// By convention anonymous users give an e-mail address as the password.
/// `.invalid` never exists (RFC 2606).
const ANONYMOUS_PASSWORD: &str = "guest@netscope.invalid";

/// Result of the opt-in check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type)]
#[serde(rename_all = "camelCase")]
pub struct FtpInfo {
    /// Anyone can sign in without an account.
    pub anonymous: bool,
}

/// Try to sign in as `anonymous` once, inside TLS if the server offers it.
/// `None` = the answer was not clear.
pub async fn anonymous_login(
    addr: SocketAddr,
    tls_offered: bool,
    connect_timeout: Duration,
) -> Option<bool> {
    if tls_offered {
        let endpoint = Endpoint {
            addr,
            starttls: Some(StartTlsProtocol::Ftp),
        };
        // Greeting and `AUTH TLS` are part of the handshake here.
        if let Some((_, stream)) = tls::handshake(endpoint, None, LOGIN_TIMEOUT).await {
            return finish(sign_in(Dialog::new(stream, Vec::new()))).await;
        }
    }
    let connect = TcpStream::connect(addr);
    let stream = tokio::time::timeout(connect_timeout, connect)
        .await
        .ok()?
        .ok()?;
    let answer = finish(async {
        let mut dialog = Dialog::new(stream, Vec::new());
        if dialog.reply().await?.code != 220 {
            return None;
        }
        sign_in(dialog).await
    })
    .await?;
    // The server offers TLS we cannot speak (too old): a refusal may only
    // mean "encrypt first".
    (answer || !tls_offered).then_some(answer)
}

async fn finish(attempt: impl Future<Output = Option<bool>>) -> Option<bool> {
    tokio::time::timeout(LOGIN_TIMEOUT, attempt)
        .await
        .ok()
        .flatten()
}

async fn sign_in<S: AsyncRead + AsyncWrite + Unpin>(mut dialog: Dialog<S>) -> Option<bool> {
    let mut code = dialog.command("USER anonymous").await?.code;
    if code == 331 {
        code = dialog
            .command(&format!("PASS {ANONYMOUS_PASSWORD}"))
            .await?
            .code;
    }
    let _ = dialog.send("QUIT").await;
    match code {
        230 | 232 => Some(true),
        530 => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;
    use crate::portscan::starttls::tests::{FTP, Script, speak};

    async fn server(script: Script) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                speak(&mut s, "220 FTP\r\n", script, "QUIT").await;
            }
        });
        addr
    }

    const T: Duration = Duration::from_secs(2);
    const PASS: &str = "PASS guest@netscope.invalid";

    #[tokio::test]
    async fn reads_the_answer_to_an_anonymous_sign_in() {
        let cases: [(Script, Option<bool>); 6] = [
            (&[("USER anonymous", "230 in\r\n")], Some(true)),
            (
                &[
                    ("USER anonymous", "331 e-mail?\r\n"),
                    (PASS, "230-Hi\r\n230 in\r\n"),
                ],
                Some(true),
            ),
            (
                &[
                    ("USER anonymous", "331 password?\r\n"),
                    (PASS, "530 no\r\n"),
                ],
                Some(false),
            ),
            (&[("USER anonymous", "530 no\r\n")], Some(false)),
            (&[("USER anonymous", "421 busy\r\n")], None),
            (&[("USER anonymous", "nonsense\r\n")], None),
        ];
        for (script, expected) in cases {
            let addr = server(script).await;
            assert_eq!(
                anonymous_login(addr, false, T).await,
                expected,
                "{script:?}"
            );
        }
    }

    #[tokio::test]
    async fn signs_in_inside_tls_when_offered() {
        let plain = Some(("220 FTP\r\n", FTP, "AUTH TLS"));
        let addr = tls::tests::starttls_server(plain, Duration::ZERO, "230 in\r\n").await;
        assert_eq!(anonymous_login(addr, true, T).await, Some(true));
    }

    #[tokio::test]
    async fn refusal_without_the_offered_encryption_is_unclear() {
        // Announces TLS but the handshake never works.
        let addr = server(&[("USER anonymous", "530 use TLS\r\n")]).await;
        assert_eq!(anonymous_login(addr, true, T).await, None);
        let addr = server(&[("USER anonymous", "230 in\r\n")]).await;
        assert_eq!(anonymous_login(addr, true, T).await, Some(true));
    }
}
