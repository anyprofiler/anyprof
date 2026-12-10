use std::io::{Cursor, Read};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tiny_http::{Header, Method, Request, Response, Server, StatusCode};

use anyprof_export::{DiffTrace, Trace, load_diff, load_trace};

use crate::Error;
use crate::assets;
use crate::query;
use crate::token::Token;

/// Applied to every response, including 404s.
///
/// Everything is same-origin. There is no WebAssembly and no remote origin.
/// `style-src 'unsafe-inline'` covers layout numbers the page writes itself
/// (row offsets, the ruler, the tooltip). Those values are computed lengths,
/// never profile text. `script-src` does not allow `eval`.
pub(crate) const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'none'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

const POLL: Duration = Duration::from_millis(100);

/// Why [`Viewer::serve`] returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopReason {
    /// `should_stop` returned true, for example after Ctrl+C.
    Stopped,
    /// The timeout passed to [`Viewer::serve`] elapsed.
    TimedOut,
}

/// A localhost HTTP server for one profile (or a differential pair) and the built-in viewer.
///
/// Everything lives under `/t/<token>/`, where the token is 128 random bits.
/// Any other path, including a wrong token, is a 404.
pub struct Viewer {
    server: Server,
    port: u16,
    routes: Routes,
}

impl Viewer {
    /// Listen on `127.0.0.1:port`. Port 0 lets the OS pick a free port.
    ///
    /// `name` is the file name shown in the toolbar. `profile` is served
    /// unchanged at `profile` and parsed for the call tree. A file that cannot
    /// be parsed still starts the server; the page explains why.
    pub fn bind(name: &str, profile: Vec<u8>, port: u16) -> Result<Self, Error> {
        let token = Token::generate().map_err(|err| Error::Random(err.to_string()))?;
        let (server, port) = bind_listener(port)?;
        Ok(Self {
            server,
            port,
            routes: Routes::new(token, name, profile),
        })
    }

    /// Listen on `127.0.0.1:port` in differential mode comparing `before` and `after`.
    pub fn bind_diff(
        before_name: &str,
        before: Vec<u8>,
        after_name: &str,
        after: Vec<u8>,
        port: u16,
    ) -> Result<Self, Error> {
        let token = Token::generate().map_err(|err| Error::Random(err.to_string()))?;
        let (server, port) = bind_listener(port)?;
        Ok(Self {
            server,
            port,
            routes: Routes::new_diff(token, before_name, before, after_name, after),
        })
    }

    /// The URL to open: `http://127.0.0.1:<port>/t/<token>/`.
    ///
    /// It has no `#fragment`, because macOS `open` and Windows `start` drop
    /// it. The page is the viewer; it does not read a fragment.
    #[must_use]
    pub fn url(&self) -> String {
        format!(
            "http://127.0.0.1:{}/t/{}/",
            self.port,
            self.routes.token.as_str()
        )
    }

    /// The bound port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// How many times the profile itself has been requested.
    #[must_use]
    pub fn profile_requests(&self) -> usize {
        self.routes.profile_requests.load(Ordering::Relaxed)
    }

    /// Answer requests until `should_stop` returns true or `timeout` elapses.
    ///
    /// `should_stop` is polled about every 100 ms.
    pub fn serve(
        &self,
        mut should_stop: impl FnMut() -> bool,
        timeout: Option<Duration>,
    ) -> Result<StopReason, Error> {
        let deadline = timeout.map(|timeout| Instant::now() + timeout);
        loop {
            if should_stop() {
                return Ok(StopReason::Stopped);
            }
            let wait = match deadline {
                Some(deadline) => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Ok(StopReason::TimedOut);
                    }
                    left.min(POLL)
                }
                None => POLL,
            };
            match self.server.recv_timeout(wait) {
                Ok(Some(request)) => self.handle(request),
                Ok(None) => {}
                Err(err) => return Err(Error::Serve(err)),
            }
        }
    }

    fn handle(&self, request: Request) {
        let accepts_gzip = request
            .headers()
            .iter()
            .filter(|header| header.field.equiv("Accept-Encoding"))
            .any(|header| accepts_gzip(header.value.as_str()));
        let reply = self
            .routes
            .route(request.method(), request.url(), accepts_gzip);
        tracing::debug!(
            method = %request.method(),
            status = reply.status,
            "viewer request"
        );
        if let Err(err) = request.respond(reply.into_response()) {
            tracing::debug!("viewer response was not delivered: {err}");
        }
    }
}

fn bind_listener(port: u16) -> Result<(Server, u16), Error> {
    let server = Server::http(("127.0.0.1", port)).map_err(|source| Error::Bind {
        port,
        message: source.to_string(),
    })?;
    let bound = server
        .server_addr()
        .to_ip()
        .map(|addr| addr.port())
        .ok_or_else(|| Error::Bind {
            port,
            message: "listener has no IP address".to_string(),
        })?;
    Ok((server, bound))
}

enum RouteMode {
    Single {
        name: String,
        profile: Arc<[u8]>,
        trace: Result<Box<Trace>, String>,
    },
    Diff {
        name: String,
        before_name: String,
        after_name: String,
        before: Arc<[u8]>,
        after: Arc<[u8]>,
        diff: Result<Box<DiffTrace>, String>,
    },
}

struct Routes {
    token: Token,
    mode: RouteMode,
    profile_requests: AtomicUsize,
    announced: std::sync::atomic::AtomicBool,
}

impl Routes {
    fn new(token: Token, name: &str, profile: Vec<u8>) -> Self {
        let trace = load_trace(&profile)
            .map(Box::new)
            .map_err(|err| err.to_string());
        Self {
            token,
            mode: RouteMode::Single {
                name: name.to_string(),
                profile: profile.into(),
                trace,
            },
            profile_requests: AtomicUsize::new(0),
            announced: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn new_diff(
        token: Token,
        before_name: &str,
        before: Vec<u8>,
        after_name: &str,
        after: Vec<u8>,
    ) -> Self {
        let diff = load_diff(&before, &after)
            .map(Box::new)
            .map_err(|err| err.to_string());
        Self {
            token,
            mode: RouteMode::Diff {
                name: format!("{before_name} → {after_name}"),
                before_name: before_name.to_string(),
                after_name: after_name.to_string(),
                before: before.into(),
                after: after.into(),
                diff,
            },
            profile_requests: AtomicUsize::new(0),
            announced: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn total_bytes(&self) -> usize {
        match &self.mode {
            RouteMode::Single { profile, .. } => profile.len(),
            RouteMode::Diff { before, after, .. } => before.len().saturating_add(after.len()),
        }
    }

    fn announce(&self) {
        if !self
            .announced
            .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            tracing::info!(bytes = self.total_bytes(), "browser fetched the profile");
        }
    }

    fn route(&self, method: &Method, url: &str, accepts_gzip: bool) -> Reply {
        let (path, query) = url.split_once('?').unwrap_or((url, ""));
        let path = path.split('#').next().unwrap_or(path);
        let Some(rest) = path.strip_prefix("/t/") else {
            return Reply::not_found();
        };
        let (token, tail) = match rest.split_once('/') {
            Some((token, tail)) => (token, Some(tail)),
            None => (rest, None),
        };
        if !self.token.matches(token) {
            return Reply::not_found();
        }
        if !matches!(method, Method::Get | Method::Head) {
            return Reply::method_not_allowed();
        }
        match tail {
            None => Reply::redirect(format!("/t/{}/", self.token.as_str())),
            Some("" | "index.html") => self.asset("index.html", accepts_gzip),
            Some("profile") => {
                self.profile_requests.fetch_add(1, Ordering::Relaxed);
                self.announce();
                let payload = match &self.mode {
                    RouteMode::Single { profile, .. } => Arc::clone(profile),
                    RouteMode::Diff { after, .. } => Arc::clone(after),
                };
                Reply::ok("application/octet-stream", Body::Shared(payload))
            }
            Some("before") => match &self.mode {
                RouteMode::Diff { before, .. } => {
                    self.profile_requests.fetch_add(1, Ordering::Relaxed);
                    self.announce();
                    Reply::ok("application/octet-stream", Body::Shared(Arc::clone(before)))
                }
                RouteMode::Single { .. } => Reply::not_found(),
            },
            Some("after") => match &self.mode {
                RouteMode::Diff { after, .. } => {
                    self.profile_requests.fetch_add(1, Ordering::Relaxed);
                    self.announce();
                    Reply::ok("application/octet-stream", Body::Shared(Arc::clone(after)))
                }
                RouteMode::Single { .. } => Reply::not_found(),
            },
            Some("session") => {
                self.announce();
                match &self.mode {
                    RouteMode::Single { name, trace, .. } => match trace {
                        Ok(trace) => Reply::json(200, &query::session_json(name, trace)),
                        Err(message) => Reply::json_error(422, message),
                    },
                    RouteMode::Diff {
                        name,
                        before_name,
                        after_name,
                        diff,
                        ..
                    } => match diff {
                        Ok(diff) => Reply::json(
                            200,
                            &query::diff_session_json(name, before_name, after_name, diff),
                        ),
                        Err(message) => Reply::json_error(422, message),
                    },
                }
            }
            Some("tree") => match &self.mode {
                RouteMode::Single { trace, .. } => match trace {
                    Ok(trace) => match query::tree_json(trace, query) {
                        Ok(body) => Reply::json(200, &body),
                        Err(message) => Reply::json_error(400, &message),
                    },
                    Err(message) => Reply::json_error(422, message),
                },
                RouteMode::Diff { diff, .. } => match diff {
                    Ok(diff) => match query::diff_tree_json(diff, query) {
                        Ok(body) => Reply::json(200, &body),
                        Err(message) => Reply::json_error(400, &message),
                    },
                    Err(message) => Reply::json_error(422, message),
                },
            },
            Some("timeline") => match &self.mode {
                RouteMode::Single { trace, .. } => match trace {
                    Ok(trace) => match query::timeline_json(trace, query) {
                        Ok(body) => Reply::json(200, &body),
                        Err(message) => Reply::json_error(422, &message),
                    },
                    Err(message) => Reply::json_error(422, message),
                },
                RouteMode::Diff { .. } => {
                    Reply::json_error(422, "differential profiles do not have a timeline")
                }
            },
            Some("flamechart") => match &self.mode {
                RouteMode::Single { trace, .. } => match trace {
                    Ok(trace) => match query::flamechart_json(trace, query) {
                        Ok(body) => Reply::json(200, &body),
                        Err(message) => Reply::json_error(422, &message),
                    },
                    Err(message) => Reply::json_error(422, message),
                },
                RouteMode::Diff { .. } => {
                    Reply::json_error(422, "differential profiles do not have a flame chart")
                }
            },
            Some("source") => match &self.mode {
                RouteMode::Single { trace, .. } => match trace {
                    Ok(trace) => match query::source_json(trace, query) {
                        Ok(body) => Reply::json(200, &body),
                        Err(message) => Reply::json_error(400, &message),
                    },
                    Err(message) => Reply::json_error(422, message),
                },
                RouteMode::Diff { diff, .. } => match diff {
                    Ok(diff) => match query::diff_source_json(diff, query) {
                        Ok(body) => Reply::json(200, &body),
                        Err(message) => Reply::json_error(400, &message),
                    },
                    Err(message) => Reply::json_error(422, message),
                },
            },
            Some(name) => self.asset(name, accepts_gzip),
        }
    }

    fn asset(&self, name: &str, accepts_gzip: bool) -> Reply {
        match assets::lookup(name) {
            Some(asset) if accepts_gzip => {
                let mut reply = Reply::ok(asset.content_type, Body::Static(asset.gzip));
                reply.gzip = true;
                reply
            }
            Some(asset) => match gunzip(asset.gzip) {
                Some(bytes) => Reply::ok(asset.content_type, Body::Owned(bytes)),
                None => Reply::not_found(),
            },
            None => Reply::not_found(),
        }
    }
}

fn accepts_gzip(header: &str) -> bool {
    header.split(',').any(|coding| {
        let mut parts = coding.split(';');
        let name = parts.next().unwrap_or_default().trim();
        let refused = parts.any(|param| {
            param
                .trim()
                .strip_prefix("q=")
                .and_then(|q| q.trim().parse::<f32>().ok())
                .is_some_and(|q| q <= 0.0)
        });
        (name.eq_ignore_ascii_case("gzip") || name == "*") && !refused
    })
}

fn gunzip(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(bytes)
        .read_to_end(&mut out)
        .ok()?;
    Some(out)
}

enum Body {
    Static(&'static [u8]),
    Shared(Arc<[u8]>),
    Owned(Vec<u8>),
}

impl AsRef<[u8]> for Body {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Static(bytes) => bytes,
            Self::Shared(bytes) => bytes,
            Self::Owned(bytes) => bytes,
        }
    }
}

struct Reply {
    status: u16,
    content_type: &'static str,
    body: Body,
    gzip: bool,
    location: Option<String>,
}

impl Reply {
    fn ok(content_type: &'static str, body: Body) -> Self {
        Self {
            status: 200,
            content_type,
            body,
            gzip: false,
            location: None,
        }
    }

    fn text(status: u16, message: &'static str) -> Self {
        Self {
            status,
            content_type: "text/plain; charset=utf-8",
            body: Body::Static(message.as_bytes()),
            gzip: false,
            location: None,
        }
    }

    fn not_found() -> Self {
        Self::text(404, "not found\n")
    }

    fn method_not_allowed() -> Self {
        Self::text(405, "method not allowed\n")
    }

    fn redirect(location: String) -> Self {
        let mut reply = Self::text(301, "moved\n");
        reply.location = Some(location);
        reply
    }

    fn json(status: u16, body: &[u8]) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: Body::Owned(body.to_vec()),
            gzip: false,
            location: None,
        }
    }

    fn json_error(status: u16, message: &str) -> Self {
        let body = serde_json::json!({ "error": message }).to_string();
        Self::json(status, body.as_bytes())
    }

    fn headers(&self) -> Vec<(&'static str, String)> {
        let mut headers = vec![
            ("Content-Type", self.content_type.to_string()),
            (
                "Content-Security-Policy",
                CONTENT_SECURITY_POLICY.to_string(),
            ),
            ("X-Content-Type-Options", "nosniff".to_string()),
            ("Referrer-Policy", "no-referrer".to_string()),
            ("Cache-Control", "no-store".to_string()),
        ];
        if self.gzip {
            headers.push(("Content-Encoding", "gzip".to_string()));
            headers.push(("Vary", "Accept-Encoding".to_string()));
        }
        if self.status == 405 {
            headers.push(("Allow", "GET, HEAD".to_string()));
        }
        if let Some(location) = &self.location {
            headers.push(("Location", location.clone()));
        }
        headers
    }

    fn into_response(self) -> Response<Cursor<Body>> {
        let headers = self
            .headers()
            .into_iter()
            .filter_map(|(field, value)| Header::from_bytes(field, value).ok())
            .collect();
        let length = self.body.as_ref().len();
        Response::new(
            StatusCode(self.status),
            headers,
            Cursor::new(self.body),
            Some(length),
            None,
        )
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpStream;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use tiny_http::Method;

    use super::{CONTENT_SECURITY_POLICY, Reply, Routes, StopReason, Viewer, accepts_gzip, gunzip};
    use crate::token::Token;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";

    fn routes() -> Routes {
        Routes::new(
            Token::from_hex(TOKEN),
            "cpu.cpuprofile",
            b"{\"nodes\":[]}".to_vec(),
        )
    }

    fn get(routes: &Routes, url: &str) -> Reply {
        routes.route(&Method::Get, url, true)
    }

    fn header(reply: &Reply, name: &str) -> Option<String> {
        reply
            .headers()
            .into_iter()
            .find(|(field, _)| field.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
    }

    #[test]
    fn wrong_or_missing_token_is_404() {
        let routes = routes();
        for url in [
            "/",
            "/index.html",
            "/profile",
            "/t/",
            "/t//",
            "/t//profile",
            "/t/0123456789abcdef0123456789abcdee/",
            "/t/0123456789abcdef0123456789abcdee/profile",
            "/t/0123456789ABCDEF0123456789ABCDEF/profile",
            "/t/0123456789abcdef0123456789abcde/profile",
            "/t/0123456789abcdef0123456789abcdef0/profile",
            "/T/0123456789abcdef0123456789abcdef/profile",
            "/x/t/0123456789abcdef0123456789abcdef/profile",
        ] {
            let reply = get(&routes, url);
            assert_eq!(reply.status, 404, "{url}");
            assert_eq!(header(&reply, "Content-Encoding"), None, "{url}");
        }
        assert_eq!(routes.profile_requests.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn wrong_token_is_404_for_every_method() {
        let routes = routes();
        let reply = routes.route(&Method::Post, "/t/nope/profile", true);
        assert_eq!(reply.status, 404);
        let reply = routes.route(&Method::Post, &format!("/t/{TOKEN}/profile"), true);
        assert_eq!(reply.status, 405);
        assert_eq!(header(&reply, "Allow").as_deref(), Some("GET, HEAD"));
        let head = routes.route(&Method::Head, &format!("/t/{TOKEN}/profile"), true);
        assert_eq!(head.status, 200);
    }

    #[test]
    fn traversal_and_encoded_names_are_404() {
        let routes = routes();
        for tail in [
            "../index.html",
            "..%2findex.html",
            "%2e%2e/index.html",
            "%69ndex.html",
            "./index.html",
            "sub/index.html",
            "..\\index.html",
            "index.html/",
            "index.html.gz",
            "profile/",
            "profile/..",
            "..",
            ".",
            "../../../../etc/passwd",
            "..%5c..%5cwindows%5cwin.ini",
            "C:\\Windows\\win.ini",
            "/etc/passwd",
            "Cargo.toml",
            "src/lib.rs",
        ] {
            let url = format!("/t/{TOKEN}/{tail}");
            assert_eq!(get(&routes, &url).status, 404, "{url}");
        }
        assert_eq!(get(&routes, "/t/../t/x/index.html").status, 404);
    }

    #[test]
    fn root_without_slash_redirects_and_the_page_is_the_viewer() {
        let routes = routes();
        let reply = get(&routes, &format!("/t/{TOKEN}"));
        assert_eq!(reply.status, 301);
        assert_eq!(
            header(&reply, "Location").as_deref(),
            Some(format!("/t/{TOKEN}/").as_str())
        );

        let reply = get(&routes, &format!("/t/{TOKEN}/"));
        assert_eq!(reply.status, 200);
        assert_eq!(
            header(&reply, "Content-Type").as_deref(),
            Some("text/html; charset=utf-8")
        );
        let body = String::from_utf8(gunzip(reply.body.as_ref()).unwrap()).unwrap();
        assert!(body.contains("data-testid=\"app\""), "{body}");
        assert!(body.contains("app.js"), "{body}");
        assert!(!body.contains("profileURL"), "{body}");
        assert!(!body.contains("speedscope"), "{body}");
        assert!(!body.contains("cpu.cpuprofile"), "{body}");
    }

    #[test]
    fn file_name_is_json_text_not_markup() {
        let name = "a b&c<\"x'><img src=x onerror=alert(1)>.txt";
        let routes = Routes::new(Token::from_hex(TOKEN), name, b"main;work 3\n".to_vec());
        let page = get(&routes, &format!("/t/{TOKEN}/"));
        let html = String::from_utf8(gunzip(page.body.as_ref()).unwrap()).unwrap();
        assert!(!html.contains(name), "{html}");
        assert!(!html.contains("<img"), "{html}");
        let session = get(&routes, &format!("/t/{TOKEN}/session"));
        assert_eq!(session.status, 200);
        let json: serde_json::Value = serde_json::from_slice(session.body.as_ref()).unwrap();
        assert_eq!(json["name"], name);
        assert_eq!(json["timeline"], serde_json::Value::Null);
        assert!(
            json["timelineDisabled"]
                .as_str()
                .unwrap()
                .to_ascii_lowercase()
                .contains("not when")
                || json["timelineDisabled"]
                    .as_str()
                    .unwrap()
                    .contains("no timeline")
                || json["timelineDisabled"]
                    .as_str()
                    .unwrap()
                    .contains("not a clock")
                || json["timelineDisabled"]
                    .as_str()
                    .unwrap()
                    .contains("Collapsed"),
            "{}",
            json["timelineDisabled"]
        );
        assert_eq!(json["total"], 3);
        let tree = get(&routes, &format!("/t/{TOKEN}/tree?invert=1"));
        assert_eq!(tree.status, 200);
        let tree: serde_json::Value = serde_json::from_slice(tree.body.as_ref()).unwrap();
        assert_eq!(tree["total"], 3);
        assert_eq!(tree["nodes"][0]["depth"], 0);
        let timeline = get(&routes, &format!("/t/{TOKEN}/timeline"));
        assert_eq!(timeline.status, 422);
        let timeline: serde_json::Value = serde_json::from_slice(timeline.body.as_ref()).unwrap();
        assert!(timeline["error"].as_str().unwrap().len() > 10);
    }

    #[test]
    fn profile_is_served_raw_and_counted() {
        let routes = routes();
        let reply = get(&routes, &format!("/t/{TOKEN}/profile?x=1"));
        assert_eq!(reply.status, 200);
        assert_eq!(reply.body.as_ref(), b"{\"nodes\":[]}");
        assert_eq!(
            header(&reply, "Content-Type").as_deref(),
            Some("application/octet-stream")
        );
        assert_eq!(header(&reply, "Content-Encoding"), None);
        assert_eq!(routes.profile_requests.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn assets_are_gzip_with_their_content_type() {
        let routes = routes();
        let reply = get(&routes, &format!("/t/{TOKEN}/index.html"));
        assert_eq!(reply.status, 200);
        assert_eq!(header(&reply, "Content-Encoding").as_deref(), Some("gzip"));
        assert_eq!(header(&reply, "Vary").as_deref(), Some("Accept-Encoding"));
        assert_eq!(
            header(&reply, "Content-Type").as_deref(),
            Some("text/html; charset=utf-8")
        );
        let html = String::from_utf8(gunzip(reply.body.as_ref()).unwrap()).unwrap();
        assert!(html.contains("<title>anyprof</title>"), "{html}");

        let plain = routes.route(&Method::Get, &format!("/t/{TOKEN}/index.html"), false);
        assert_eq!(header(&plain, "Content-Encoding"), None);
        assert_eq!(std::str::from_utf8(plain.body.as_ref()).unwrap(), html);
    }

    #[test]
    fn every_response_carries_the_security_headers_and_no_cors() {
        let routes = routes();
        for url in [
            format!("/t/{TOKEN}/"),
            format!("/t/{TOKEN}/index.html"),
            format!("/t/{TOKEN}/profile"),
            format!("/t/{TOKEN}/missing.js"),
            "/nope".to_string(),
        ] {
            let reply = get(&routes, &url);
            assert_eq!(
                header(&reply, "Content-Security-Policy").as_deref(),
                Some(CONTENT_SECURITY_POLICY),
                "{url}"
            );
            assert_eq!(
                header(&reply, "X-Content-Type-Options").as_deref(),
                Some("nosniff")
            );
            assert_eq!(header(&reply, "Access-Control-Allow-Origin"), None);
        }
        assert!(CONTENT_SECURITY_POLICY.starts_with("default-src 'self';"));
        assert!(!CONTENT_SECURITY_POLICY.contains('*'));
        assert!(!CONTENT_SECURITY_POLICY.contains("'unsafe-eval'"));
        assert!(!CONTENT_SECURITY_POLICY.contains("wasm-unsafe-eval"));
        assert!(!CONTENT_SECURITY_POLICY.contains("blob:"));
        assert!(!CONTENT_SECURITY_POLICY.contains("data:"));
    }

    #[test]
    fn accept_encoding_parsing() {
        assert!(accepts_gzip("gzip, deflate, br, zstd"));
        assert!(accepts_gzip("br;q=1.0, GZIP;q=0.5"));
        assert!(accepts_gzip("*"));
        assert!(!accepts_gzip("gzip;q=0"));
        assert!(!accepts_gzip("br, deflate"));
        assert!(!accepts_gzip("identity"));
        assert!(!accepts_gzip(""));
    }

    /// One raw HTTP/1.0 request against a live viewer.
    fn fetch(port: u16, request: &str) -> (String, Vec<u8>) {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut reader = BufReader::new(stream);
        let mut head = String::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line == "\r\n" || line.is_empty() {
                break;
            }
            head.push_str(&line);
        }
        let mut body = Vec::new();
        reader.read_to_end(&mut body).unwrap();
        (head, body)
    }

    #[test]
    fn live_server_on_loopback_serves_and_stops() {
        let viewer = Arc::new(Viewer::bind("cpu.pb.gz", vec![0x1f, 0x8b, 1, 2], 0).unwrap());
        assert_ne!(viewer.port(), 0);
        let url = viewer.url();
        assert!(url.starts_with(&format!("http://127.0.0.1:{}/t/", viewer.port())));
        assert!(url.ends_with('/'));
        assert!(!url.contains('#'));
        let token = url.rsplit('/').nth(1).unwrap().to_string();
        assert_eq!(token.len(), 32);

        let stop = Arc::new(AtomicBool::new(false));
        let serving = {
            let viewer = Arc::clone(&viewer);
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || viewer.serve(|| stop.load(Ordering::SeqCst), None))
        };

        let port = viewer.port();
        let (head, body) = fetch(
            port,
            &format!("GET /t/{token}/profile HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n"),
        );
        assert!(
            head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200"),
            "{head}"
        );
        assert_eq!(body, [0x1f, 0x8b, 1, 2]);
        assert!(
            !head.to_ascii_lowercase().contains("content-encoding"),
            "{head}"
        );

        let (head, _) = fetch(
            port,
            &format!(
                "GET /t/{token}/index.html HTTP/1.0\r\nHost: 127.0.0.1\r\nAccept-Encoding: gzip\r\n\r\n"
            ),
        );
        let lower = head.to_ascii_lowercase();
        assert!(lower.contains("content-encoding: gzip"), "{head}");
        assert!(
            lower.contains("content-security-policy: default-src 'self'"),
            "{head}"
        );
        assert!(!lower.contains("access-control-allow-origin"), "{head}");

        let (head, _) = fetch(
            port,
            "GET /t/00000000000000000000000000000000/profile HTTP/1.0\r\n\r\n",
        );
        assert!(head.contains(" 404"), "{head}");
        let (head, _) = fetch(
            port,
            &format!("GET /t/{token}/../../Cargo.toml HTTP/1.0\r\n\r\n"),
        );
        assert!(head.contains(" 404"), "{head}");

        assert_eq!(viewer.profile_requests(), 1);
        stop.store(true, Ordering::SeqCst);
        assert_eq!(serving.join().unwrap().unwrap(), StopReason::Stopped);
    }

    #[test]
    fn serve_returns_after_the_timeout() {
        let viewer = Viewer::bind("x.collapsed", b"a;b 1\n".to_vec(), 0).unwrap();
        let reason = viewer
            .serve(|| false, Some(Duration::from_millis(150)))
            .unwrap();
        assert_eq!(reason, StopReason::TimedOut);
    }

    #[test]
    fn binding_a_busy_port_fails_clearly() {
        let first = Viewer::bind("a", Vec::new(), 0).unwrap();
        let Err(err) = Viewer::bind("b", Vec::new(), first.port()) else {
            panic!("second bind on the same port should fail");
        };
        assert!(err.to_string().contains(&first.port().to_string()), "{err}");
    }

    #[test]
    fn source_endpoint_reads_profile_referenced_files_and_refuses_traversal() {
        let dir = std::env::temp_dir().join(format!("anyprof-web-src-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let src_path = dir.join("app.py");
        std::fs::write(
            &src_path,
            "def entry():\n    return hot()\ndef hot():\n    return 42\n",
        )
        .unwrap();
        let file_str = src_path.to_string_lossy().replace('\\', "/");
        let speedscope = serde_json::json!({
            "$schema": "https://www.speedscope.app/file-format-schema.json",
            "shared": {
                "frames": [
                    { "name": "[python] entry", "file": file_str, "line": 2 },
                    { "name": "[python] hot", "file": file_str, "line": 4 },
                    { "name": "[node] timer", "file": "node:internal/timers", "line": 10 },
                    { "name": "[python] sneaky", "file": "/tmp/anyprof/../etc/passwd", "line": 1 }
                ]
            },
            "profiles": [{
                "type": "sampled",
                "name": "main",
                "unit": "none",
                "startValue": 0,
                "endValue": 5,
                "samples": [[0, 1], [2], [3]],
                "weights": [3, 1, 1]
            }]
        })
        .to_string();

        let routes = Routes::new(Token::from_hex(TOKEN), "demo.json", speedscope.into_bytes());
        let session = get(&routes, &format!("/t/{TOKEN}/session"));
        let session_val: serde_json::Value = serde_json::from_slice(session.body.as_ref()).unwrap();
        let frames = session_val["frames"].as_array().unwrap();
        let find_frame = |name: &str| -> usize {
            frames
                .iter()
                .position(|f| f["name"].as_str() == Some(name))
                .unwrap()
        };

        let hot_id = find_frame("hot");
        let reply = get(&routes, &format!("/t/{TOKEN}/source?frame={hot_id}"));
        assert_eq!(reply.status, 200);
        let body: serde_json::Value = serde_json::from_slice(reply.body.as_ref()).unwrap();
        assert_eq!(body["available"], true, "{body}");
        assert_eq!(body["line"], 4);
        assert_eq!(body["totalLines"], 4);
        let lines = body["lines"].as_array().unwrap();
        assert_eq!(lines[1]["line"], 2);
        assert_eq!(lines[1]["weight"], 3);
        assert_eq!(lines[1]["self"], 0);
        assert_eq!(lines[3]["line"], 4);
        assert_eq!(lines[3]["weight"], 3);
        assert_eq!(lines[3]["self"], 3);

        let virtual_id = find_frame("timer");
        let v_reply = get(&routes, &format!("/t/{TOKEN}/source?frame={virtual_id}"));
        assert_eq!(v_reply.status, 200);
        let v_body: serde_json::Value = serde_json::from_slice(v_reply.body.as_ref()).unwrap();
        assert_eq!(v_body["available"], false);

        let trav_id = find_frame("sneaky");
        let t_reply = get(&routes, &format!("/t/{TOKEN}/source?frame={trav_id}"));
        assert_eq!(t_reply.status, 200);
        let t_body: serde_json::Value = serde_json::from_slice(t_reply.body.as_ref()).unwrap();
        assert_eq!(t_body["available"], false);
        assert!(
            t_body["reason"].as_str().unwrap().contains(".."),
            "{t_body}"
        );

        assert_eq!(get(&routes, &format!("/t/{TOKEN}/source")).status, 400);
        assert_eq!(
            get(&routes, &format!("/t/{TOKEN}/source?frame=9999")).status,
            400
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn flamechart_endpoint_serves_chrome_trace_and_rejects_folded_and_diff() {
        use flate2::Compression;
        use flate2::write::GzEncoder;

        let chrome_json = serde_json::json!({
            "metadata": { "source": "DevTools" },
            "traceEvents": [
                {"pid": 1, "tid": 1, "ts": 0, "ph": "M", "cat": "__metadata", "name": "thread_name", "args": {"name": "CrRendererMain"}},
                {"pid": 1, "tid": 1, "ts": 1000, "dur": 5000, "ph": "X", "cat": "devtools.timeline", "name": "RunTask", "args": {}},
                {"pid": 1, "tid": 1, "ts": 2000, "dur": 2000, "ph": "X", "cat": "devtools.timeline", "name": "Layout", "args": {}},
                {"pid": 1, "tid": 1, "ts": 1000, "ph": "P", "cat": "disabled-by-default-v8.cpu_profiler", "name": "Profile", "id": "0x1", "args": {"data": {"startTime": 1000}}},
                {"pid": 1, "tid": 1, "ts": 6000, "ph": "P", "cat": "disabled-by-default-v8.cpu_profiler", "name": "ProfileChunk", "id": "0x1", "args": {
                    "data": {
                        "cpuProfile": {
                            "nodes": [
                                {"id": 1, "callFrame": {"functionName": "(root)", "scriptId": 0}},
                                {"id": 2, "parent": 1, "callFrame": {"functionName": "runWorker", "scriptId": 1, "url": "blob:null/1234", "lineNumber": 0, "columnNumber": 0}}
                            ],
                            "samples": [2, 2]
                        },
                        "timeDeltas": [500, 3000]
                    }
                }}
            ]
        })
        .to_string();
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(chrome_json.as_bytes()).unwrap();
        let gz = enc.finish().unwrap();

        let routes = Routes::new(Token::from_hex(TOKEN), "Trace-20261209T120237.json.gz", gz);
        let sess = get(&routes, &format!("/t/{TOKEN}/session"));
        assert_eq!(sess.status, 200);
        let sess_val: serde_json::Value = serde_json::from_slice(sess.body.as_ref()).unwrap();
        assert_eq!(sess_val["format"], "chrome-trace");
        assert!(sess_val["timeline"].is_object());

        let fc = get(&routes, &format!("/t/{TOKEN}/flamechart?maxSpans=1000"));
        assert_eq!(fc.status, 200);
        let fc_val: serde_json::Value = serde_json::from_slice(fc.body.as_ref()).unwrap();
        assert_eq!(fc_val["truncated"], false);
        assert_eq!(fc_val["tracks"].as_array().unwrap().len(), 1);
        assert!(!fc_val["spans"].as_array().unwrap().is_empty());

        // blob: virtual URLs must be rejected cleanly by /source.
        let frames = sess_val["frames"].as_array().unwrap();
        let blob_id = frames
            .iter()
            .position(|f| f["name"].as_str() == Some("runWorker"))
            .unwrap();
        let src = get(&routes, &format!("/t/{TOKEN}/source?frame={blob_id}"));
        assert_eq!(src.status, 200);
        let src_val: serde_json::Value = serde_json::from_slice(src.body.as_ref()).unwrap();
        assert_eq!(src_val["available"], false);

        // Folded profile has no timeline -> 422.
        let folded = Routes::new(Token::from_hex(TOKEN), "a.collapsed", b"a;b 5\n".to_vec());
        assert_eq!(get(&folded, &format!("/t/{TOKEN}/flamechart")).status, 422);

        // Diff mode -> 422.
        let diff = Routes::new_diff(
            Token::from_hex(TOKEN),
            "before.collapsed",
            b"a;b 5\n".to_vec(),
            "after.collapsed",
            b"a;b 8\n".to_vec(),
        );
        assert_eq!(get(&diff, &format!("/t/{TOKEN}/flamechart")).status, 422);
    }
}
