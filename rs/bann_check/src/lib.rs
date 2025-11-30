use pyo3::prelude::*;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::ring;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, Stream};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::Once;
use std::time::Duration;

static INIT: Once = Once::new();

#[derive(Debug)]
struct NoVerifier;

impl ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[pyfunction]
fn banner_check(host: &str, port: u16) -> String {
    INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });

    let addr = format!("{}:{}", host, port);
    let prefix = format!("IP: {}, Port: {}\n", host, port);

    // 1. Try HTTPS for common ports
    if matches!(port, 443 | 8443) {
        let config = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
        let rc_config = Arc::new(config);

        if let Ok(server_name) = ServerName::try_from(host.to_string()) {
            if let Ok(mut conn) = ClientConnection::new(rc_config, server_name) {
                if let Ok(mut sock) = TcpStream::connect(&addr) {
                    let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = sock.set_write_timeout(Some(Duration::from_secs(2)));

                    let mut stream = Stream::new(&mut conn, &mut sock);

                    let msg = format!(
                        "GET / HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n",
                        host
                    );
                    if stream.write_all(msg.as_bytes()).is_ok() {
                        let mut buf = [0u8; 1024];
                        if let Ok(n) = stream.read(&mut buf) {
                            if n > 0 {
                                return format!("{}{}", prefix, String::from_utf8_lossy(&buf[..n]));
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Fallback to Plain TCP (Read-First or Probe)
    match TcpStream::connect(&addr) {
        Ok(mut stream) => {
            // Set timeouts to avoid hanging
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

            let mut buf = [0u8; 1024];

            // Try to read immediately for protocols that speak first (SSH, FTP, SMTP, Telnet)
            if matches!(port, 21 | 22 | 23 | 25 | 587) {
                if let Ok(n) = stream.read(&mut buf) {
                    if n > 0 {
                        return format!("{}{}", prefix, String::from_utf8_lossy(&buf[..n]));
                    }
                }
            }

            // If no banner yet, send a probe
            let payload = match port {
                // HTTP/HTTPS ports: Send a proper HTTP/1.1 request
                // If we are here for 443, it means TLS failed, so we try plain HTTP
                // which might trigger the "Bad Request" banner we saw earlier.
                80 | 443 | 8080 | 8443 | 8000 | 8008 | 3000 => format!(
                    "GET / HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n",
                    host
                )
                .into_bytes(),
                
                // Generic/Unknown: Send some newlines or HELP to trigger a response
                _ => b"HELP\r\n\r\n".to_vec(),
            };

            let _ = stream.write_all(&payload);

            match stream.read(&mut buf) {
                Ok(n) => format!("{}{}", prefix, String::from_utf8_lossy(&buf[..n])),
                Err(e) => format!("{}{}", prefix, e),
            }
        }
        Err(e) => format!("{}{}", prefix, e),
    }
}

#[pyo3::pymodule(name = "libbann_check")]
fn bann_check(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(banner_check, m)?)?;
    Ok(())
}
