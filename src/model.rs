use crate::baseline::Finding;
use reqwest::{Client, Url, redirect::Policy};
use serde::{Deserialize, Serialize};
use std::{future::Future, net::IpAddr, pin::Pin, time::Duration};

const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_ADVICE_BYTES: usize = 8 * 1024;

pub trait ModelProvider: Send + Sync {
    fn model_name(&self) -> &str;

    fn summarize<'a>(
        &'a self,
        findings: &'a [Finding],
    ) -> Pin<Box<dyn Future<Output = Result<String, ModelError>> + Send + 'a>>;
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelError {
    Timeout,
    Unreachable,
    HttpError,
    InvalidResponse,
    ResponseTooLarge,
}

pub struct OpenAiCompatible {
    client: Client,
    endpoint: Url,
    model: String,
    token: Option<String>,
    max_tokens: u16,
}

impl OpenAiCompatible {
    pub fn new(
        base_url: &str,
        model: String,
        token: Option<String>,
        timeout: Duration,
    ) -> Result<Self, String> {
        if model.trim().is_empty() || model.len() > 128 || model.chars().any(char::is_control) {
            return Err("model name must be 1–128 bytes without control characters".into());
        }
        if token.as_deref().is_some_and(|token| !valid_token(token)) {
            return Err("model token must consist of visible ASCII without spaces".into());
        }

        let mut endpoint = Url::parse(base_url).map_err(|_| "invalid model base URL")?;
        let host = endpoint.host_str().unwrap_or_default();
        let localhost = host == "localhost";
        let is_local = host
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|ip| match ip {
                IpAddr::V4(ip) => ip.is_loopback() || ip.is_private(),
                IpAddr::V6(ip) => ip.is_loopback() || ip.is_unique_local(),
            });

        if !matches!(endpoint.scheme(), "http" | "https")
            || !(is_local || localhost)
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
        {
            return Err("model base URL must use HTTP(S) with localhost or a private IP, without credentials, query, or fragment".into());
        }

        let path = format!("{}/chat/completions", endpoint.path().trim_end_matches('/'));
        endpoint.set_path(&path);
        let mut client = Client::builder()
            .redirect(Policy::none())
            .retry(reqwest::retry::never())
            .no_proxy()
            .connect_timeout(timeout.min(Duration::from_secs(5)))
            .timeout(timeout);
        if localhost {
            // Keep the TLS host name while forcing the connection to loopback.
            client = client.resolve("localhost", ([127, 0, 0, 1], 0).into());
        }
        Ok(Self {
            client: client
                .build()
                .map_err(|_| "could not create model HTTP client")?,
            endpoint,
            model,
            token,
            max_tokens: 1024,
        })
    }

    pub fn with_max_tokens(mut self, max_tokens: u16) -> Result<Self, &'static str> {
        if !(1..=8192).contains(&max_tokens) {
            return Err("SHAMSHIR_MODEL_MAX_TOKENS must be between 1 and 8192");
        }
        self.max_tokens = max_tokens;
        Ok(self)
    }

    async fn request(&self, findings: &[Finding]) -> Result<String, ModelError> {
        let evidence = serde_json::to_string(findings).map_err(|_| ModelError::InvalidResponse)?;
        let mut request = self.client.post(self.endpoint.clone()).json(&ChatRequest {
            model: &self.model,
            stream: false,
            max_tokens: self.max_tokens,
            messages: [
                Message {
                    role: "system",
                    content: "Explain these Linux hardening findings for a system administrator. Summarize failures and missing evidence, then suggest remediation for manual review. Preserve the recorded verdicts as facts. Use plain text. Do not claim that any changes were performed.",
                },
                Message { role: "user", content: &evidence },
            ],
        });
        if let Some(token) = &self.token {
            request = request.bearer_auth(token);
        }
        let mut response = request.send().await.map_err(transport_error)?;
        if !response.status().is_success() {
            return Err(ModelError::HttpError);
        }

        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(transport_error)? {
            if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(ModelError::ResponseTooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        let response: ChatResponse =
            serde_json::from_slice(&body).map_err(|_| ModelError::InvalidResponse)?;
        let content = response
            .choices
            .into_iter()
            .next()
            .and_then(|choice| choice.message.content)
            .ok_or(ModelError::InvalidResponse)?;
        let content = content.trim();
        if content.is_empty() {
            return Err(ModelError::InvalidResponse);
        }
        if content.len() > MAX_ADVICE_BYTES {
            return Err(ModelError::ResponseTooLarge);
        }
        Ok(content.into())
    }
}

impl ModelProvider for OpenAiCompatible {
    fn model_name(&self) -> &str {
        &self.model
    }

    fn summarize<'a>(
        &'a self,
        findings: &'a [Finding],
    ) -> Pin<Box<dyn Future<Output = Result<String, ModelError>> + Send + 'a>> {
        Box::pin(self.request(findings))
    }
}

pub(crate) fn valid_token(token: &str) -> bool {
    !token.is_empty() && token.bytes().all(|byte| byte.is_ascii_graphic())
}

fn transport_error(error: reqwest::Error) -> ModelError {
    if error.is_timeout() {
        ModelError::Timeout
    } else {
        ModelError::Unreachable
    }
}

#[derive(Serialize)]
struct ChatRequest<'a> {
    model: &'a str,
    stream: bool,
    max_tokens: u16,
    messages: [Message<'a>; 2],
}

#[derive(Serialize)]
struct Message<'a> {
    role: &'static str,
    content: &'a str,
}

#[derive(Deserialize)]
struct ChatResponse {
    choices: Vec<Choice>,
}

#[derive(Deserialize)]
struct Choice {
    message: ResponseMessage,
}

#[derive(Deserialize)]
struct ResponseMessage {
    content: Option<String>,
}
