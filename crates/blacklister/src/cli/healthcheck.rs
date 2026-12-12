//! `healthcheck`: a dependency-free HTTP/1.1 probe of `/readyz`.
//!
//! The container image has no shell or curl, so the binary probes itself. Plain HTTP over a
//! blocking socket with timeouts is all that is needed for a loopback request; the status
//! line decides (2xx healthy, anything else unhealthy).

use std::{
    io::{BufRead as _, BufReader, Read as _, Write as _},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs as _},
    process::ExitCode,
    time::Duration,
};

use super::HealthcheckArgs;
use crate::config::{Sources, listen_address};

/// A parsed `http://host[:port][/path]` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ProbeUrl {
    host: String,
    port: u16,
    path: String,
}

impl ProbeUrl {
    /// Parses an `http://` URL. HTTPS is not supported: the probe targets loopback.
    pub(super) fn parse(url: &str) -> Result<Self, String> {
        let rest = url
            .strip_prefix("http://")
            .ok_or_else(|| format!("`{url}`: only http:// URLs are supported"))?;
        let (authority, path) = rest
            .find('/')
            .map_or((rest, "/"), |slash| (&rest[..slash], &rest[slash..]));
        let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
            let (host, after) = bracketed
                .split_once(']')
                .ok_or_else(|| format!("`{url}`: unterminated IPv6 address"))?;
            (host, after.strip_prefix(':'))
        } else {
            match authority.rsplit_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            }
        };
        if host.is_empty() {
            return Err(format!("`{url}`: missing host"));
        }
        let port = port
            .map(str::parse)
            .transpose()
            .map_err(|_| format!("`{url}`: invalid port"))?
            .unwrap_or(80);
        Ok(Self {
            host: host.to_owned(),
            port,
            path: path.to_owned(),
        })
    }

    /// The `/readyz` URL of a server listening on `listen`, with an unspecified address
    /// (`0.0.0.0`, `::`) replaced by loopback.
    pub(super) fn readyz(listen: SocketAddr) -> Self {
        let ip = match listen.ip() {
            IpAddr::V4(ip) if ip.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(ip) if ip.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
            ip => ip,
        };
        Self {
            host: ip.to_string(),
            port: listen.port(),
            path: "/readyz".to_owned(),
        }
    }

    fn host_header(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Sends `GET` and returns the response status code.
pub(super) fn probe(url: &ProbeUrl, timeout: Duration) -> Result<u16, String> {
    let address = (url.host.as_str(), url.port)
        .to_socket_addrs()
        .map_err(|error| format!("cannot resolve {}: {error}", url.host))?
        .next()
        .ok_or_else(|| format!("{} has no address", url.host))?;
    let mut stream = TcpStream::connect_timeout(&address, timeout)
        .map_err(|error| format!("cannot connect to {address}: {error}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .and_then(|()| stream.set_write_timeout(Some(timeout)))
        .map_err(|error| error.to_string())?;
    // One write, so the request reaches the peer as a single segment.
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: blacklister-healthcheck\r\n\
         Connection: close\r\n\r\n",
        url.path,
        url.host_header()
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|error| format!("cannot send the request: {error}"))?;
    let mut status_line = String::new();
    // At most 1 KiB: the peer is not trusted to send a short line.
    BufReader::new(stream.take(1024))
        .read_line(&mut status_line)
        .map_err(|error| format!("cannot read the response: {error}"))?;
    parse_status(&status_line)
}

fn parse_status(line: &str) -> Result<u16, String> {
    let mut parts = line.split_whitespace();
    match (parts.next(), parts.next().map(str::parse::<u16>)) {
        (Some(version), Some(Ok(status))) if version.starts_with("HTTP/") => Ok(status),
        _ => Err(format!("not an HTTP response: {:?}", line.trim_end())),
    }
}

/// Runs the healthcheck: exit code 0 on a 2xx answer, 1 otherwise.
pub(super) fn run(sources: &Sources, args: &HealthcheckArgs) -> ExitCode {
    let url = match &args.url {
        Some(url) => ProbeUrl::parse(url),
        None => listen_address(sources)
            .map(ProbeUrl::readyz)
            .map_err(|error| error.to_string()),
    };
    let result = url.and_then(|url| probe(&url, Duration::from_secs(args.timeout.max(1))));
    match result {
        Ok(status) if (200..300).contains(&status) => ExitCode::SUCCESS,
        Ok(status) => {
            eprintln!("unhealthy: HTTP {status}");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("unhealthy: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{net::TcpListener, thread};

    use super::*;

    #[test]
    fn urls() {
        assert_eq!(
            ProbeUrl::parse("http://127.0.0.1:3000/readyz").unwrap(),
            ProbeUrl {
                host: "127.0.0.1".to_owned(),
                port: 3000,
                path: "/readyz".to_owned()
            }
        );
        let v6 = ProbeUrl::parse("http://[::1]:8080").unwrap();
        assert_eq!(
            (v6.host.as_str(), v6.port, v6.path.as_str()),
            ("::1", 8080, "/")
        );
        assert_eq!(v6.host_header(), "[::1]:8080");
        assert_eq!(ProbeUrl::parse("http://localhost/x").unwrap().port, 80);
        assert!(ProbeUrl::parse("https://example.org/").is_err());
        assert!(ProbeUrl::parse("http://:80/").is_err());
        assert!(ProbeUrl::parse("http://h:nope/").is_err());
    }

    #[test]
    fn unspecified_listen_addresses_become_loopback() {
        let url = ProbeUrl::readyz("0.0.0.0:3000".parse().unwrap());
        assert_eq!(url.host_header(), "127.0.0.1:3000");
        assert_eq!(url.path, "/readyz");
        let url = ProbeUrl::readyz("[::]:3000".parse().unwrap());
        assert_eq!(url.host_header(), "[::1]:3000");
    }

    #[test]
    fn status_lines() {
        assert_eq!(parse_status("HTTP/1.1 200 OK\r\n"), Ok(200));
        assert_eq!(parse_status("HTTP/1.0 503 Service Unavailable"), Ok(503));
        assert!(parse_status("SSH-2.0-OpenSSH").is_err());
        assert!(parse_status("").is_err());
    }

    /// Serves one request with `response` and returns the URL of the server.
    fn serve_once(response: &'static str) -> (ProbeUrl, thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut chunk = [0_u8; 1024];
            while !request.ends_with(b"\r\n\r\n") {
                let read = stream.read(&mut chunk).unwrap();
                assert_ne!(read, 0, "the client closed before the end of the request");
                request.extend_from_slice(&chunk[..read]);
            }
            stream.write_all(response.as_bytes()).unwrap();
            String::from_utf8_lossy(&request).into_owned()
        });
        (ProbeUrl::readyz(address), handle)
    }

    #[test]
    fn probes_a_live_server() {
        let (url, server) = serve_once("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        assert_eq!(probe(&url, Duration::from_secs(5)), Ok(200));
        let request = server.join().unwrap();
        assert!(request.starts_with("GET /readyz HTTP/1.1\r\n"), "{request}");
        assert!(request.contains("Connection: close"));

        let (url, server) = serve_once("HTTP/1.1 503 Service Unavailable\r\n\r\n");
        assert_eq!(probe(&url, Duration::from_secs(5)), Ok(503));
        server.join().unwrap();
    }

    #[test]
    fn closed_port_is_unhealthy() {
        let address = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        assert!(probe(&ProbeUrl::readyz(address), Duration::from_secs(2)).is_err());
    }
}
