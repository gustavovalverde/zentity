//! Service configuration derived from environment variables.

use std::env;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::Duration;

const DEFAULT_PORT: u16 = 5001;
const DEFAULT_BODY_LIMIT_MB: usize = 96;
const DEFAULT_CONCURRENCY_LIMIT: usize = 4;
const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 60_000;
// HTTP integration tests execute many TFHE-heavy operations concurrently.
// Give tests a larger timeout to avoid flaky 408s from queue contention.
const DEFAULT_TEST_TIMEOUT_MS: u64 = 900_000;

fn env_trim(name: &str) -> String {
    env::var(name).unwrap_or_default().trim().to_string()
}

#[derive(Clone, Debug)]
pub struct Settings {
    port: u16,
    host: IpAddr,
    body_limit_mb: usize,
    body_limit_bytes: usize,
    internal_token: Option<String>,
    reservation_secret: String,
    concurrency_limit: usize,
    cpu_concurrency_limit: usize,
    request_timeout_ms: u64,
}

impl Settings {
    pub fn from_env() -> Self {
        let internal_token = env::var("INTERNAL_SERVICE_TOKEN").ok();
        let reservation_secret = env::var("FHE_RESERVATION_SECRET").unwrap_or_default();

        let port = env_trim("PORT").parse::<u16>().unwrap_or(DEFAULT_PORT);
        let host = env_trim("HOST")
            .parse::<IpAddr>()
            .unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        let body_limit_mb = env_trim("FHE_BODY_LIMIT_MB")
            .parse::<usize>()
            .unwrap_or(DEFAULT_BODY_LIMIT_MB);
        let body_limit_bytes = body_limit_mb.saturating_mul(1024 * 1024);
        let concurrency_limit = env_trim("FHE_CONCURRENCY_LIMIT")
            .parse::<usize>()
            .ok()
            .filter(|value| *value > 0)
            .unwrap_or_else(|| {
                std::thread::available_parallelism()
                    .map(|value| value.get())
                    .unwrap_or(DEFAULT_CONCURRENCY_LIMIT)
            });
        let cpu_concurrency_limit = env_trim("FHE_CPU_CONCURRENCY_LIMIT")
            .parse::<usize>()
            .ok()
            .filter(|value| *value > 0)
            .unwrap_or(concurrency_limit);
        let request_timeout_ms = env_trim("FHE_REQUEST_TIMEOUT_MS")
            .parse::<u64>()
            .unwrap_or(DEFAULT_REQUEST_TIMEOUT_MS);

        Self {
            port,
            host,
            body_limit_mb,
            body_limit_bytes,
            internal_token,
            reservation_secret,
            concurrency_limit,
            cpu_concurrency_limit,
            request_timeout_ms,
        }
    }

    pub fn for_tests() -> Self {
        Self {
            port: DEFAULT_PORT,
            host: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            body_limit_mb: DEFAULT_BODY_LIMIT_MB,
            body_limit_bytes: DEFAULT_BODY_LIMIT_MB.saturating_mul(1024 * 1024),
            internal_token: None,
            reservation_secret: "test-fhe-reservation-secret-distinct-from-auth".to_string(),
            concurrency_limit: 32,
            cpu_concurrency_limit: 32,
            request_timeout_ms: DEFAULT_TEST_TIMEOUT_MS,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        let Some(token) = self.internal_token.as_deref() else {
            return Err("INTERNAL_SERVICE_TOKEN is required.".to_string());
        };
        if token.is_empty() || token != token.trim() {
            return Err(
                "INTERNAL_SERVICE_TOKEN must be nonempty and have no surrounding whitespace."
                    .to_string(),
            );
        }
        let secret = &self.reservation_secret;
        if secret.len() < 32 || secret != secret.trim() || secret == token {
            return Err("FHE_RESERVATION_SECRET must have at least 32 bytes, have no surrounding whitespace, and differ from INTERNAL_SERVICE_TOKEN.".to_string());
        }
        Ok(())
    }

    pub fn socket_addr(&self) -> SocketAddr {
        SocketAddr::new(self.host, self.port)
    }

    pub fn internal_token(&self) -> Option<String> {
        self.internal_token.clone()
    }

    pub fn reservation_secret(&self) -> String {
        self.reservation_secret.clone()
    }

    pub fn body_limit_bytes(&self) -> usize {
        self.body_limit_bytes
    }

    pub fn body_limit_mb(&self) -> usize {
        self.body_limit_mb
    }

    pub fn with_internal_token(mut self, token: Option<String>) -> Self {
        self.internal_token = token;
        self
    }

    pub fn with_body_limit_bytes(mut self, bytes: usize) -> Self {
        self.body_limit_bytes = bytes;
        self.body_limit_mb = bytes / (1024 * 1024);
        self
    }

    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
        self
    }

    pub fn concurrency_limit(&self) -> usize {
        self.concurrency_limit
    }

    pub fn cpu_concurrency_limit(&self) -> usize {
        self.cpu_concurrency_limit
    }

    pub fn request_timeout(&self) -> Duration {
        Duration::from_millis(self.request_timeout_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::Settings;

    #[test]
    fn rejects_missing_shared_or_padded_secrets() {
        let token = "test-transport-bearer-secret-for-settings";
        let mut settings = Settings::for_tests();
        assert!(settings.validate().is_err());

        settings = settings.with_internal_token(Some(format!(" {token}")));
        assert!(settings.validate().is_err());

        settings = settings.with_internal_token(Some(token.to_string()));
        assert!(settings.validate().is_ok());

        let valid_secret = settings.reservation_secret.clone();
        for secret in [String::new(), token.to_string(), format!("{valid_secret} ")] {
            settings.reservation_secret = secret;
            assert!(settings.validate().is_err());
        }
    }
}
