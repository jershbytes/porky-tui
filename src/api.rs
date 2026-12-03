use std::collections::HashMap;
use std::time::Duration;

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::config::Config;
use crate::record::RecordType;

#[derive(Debug, Clone, Deserialize)]
pub struct Domain {
    pub domain: String,
    pub status: Option<String>,
    #[serde(rename = "expireDate")]
    pub expire_date: Option<String>,
    #[serde(rename = "apiAccess")]
    pub api_access: Option<i64>,
    #[serde(rename = "notLocal")]
    pub not_local: Option<i64>,
}

impl Domain {
    pub fn name(&self) -> &str {
        &self.domain
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct DnsRecord {
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub record_type: String,
    pub content: String,
    pub ttl: String,
    pub prio: Option<String>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RecordsPage {
    pub cloudflare: Option<String>,
    pub records: Vec<DnsRecord>,
}

#[derive(Debug, Clone)]
pub struct NewRecord {
    pub name: String,
    pub record_type: RecordType,
    pub content: String,
    pub ttl: u32,
    pub prio: Option<u16>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DnssecEntry {
    pub key_tag: String,
    pub alg: String,
    pub digest_type: String,
    pub digest: String,
    pub pub_key: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NewDnssec {
    pub key_tag: String,
    pub alg: String,
    pub digest_type: String,
    pub digest: String,
}

#[derive(Debug, Clone)]
pub struct CreateOutcome {
    pub message: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ApiError {
    message: String,
}

impl ApiError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for ApiError {}

pub struct Client {
    http: reqwest::blocking::Client,
    base: String,
    api_key: String,
    secret_key: String,
}

impl Client {
    pub fn new(config: &Config) -> Result<Self, String> {
        let http = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(config.timeout_secs))
            .user_agent(format!("porkbun-tui/{}", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|err| format!("Could not create HTTP client: {err}"))?;

        Ok(Self {
            http,
            base: config.base_url.clone(),
            api_key: config.api_key.clone(),
            secret_key: config.secret_key.clone(),
        })
    }

    pub fn ping(&self) -> Result<(), ApiError> {
        let _: Value = self.post("/ping", json!({}))?;
        Ok(())
    }

    pub fn list_domains(&self) -> Result<Vec<Domain>, ApiError> {
        #[derive(Deserialize)]
        struct DomainList {
            #[serde(default)]
            domains: Vec<Domain>,
        }

        let mut domains = Vec::new();
        let mut start = 0u32;
        loop {
            let page: DomainList = self.post("/domain/listAll", json!({ "start": start }))?;
            let count = page.domains.len();
            domains.extend(page.domains);
            if count < 1000 || domains.len() >= 100_000 {
                break;
            }
            start += count as u32;
        }
        Ok(domains)
    }

    pub fn list_records(&self, domain: &str) -> Result<RecordsPage, ApiError> {
        self.post(&format!("/dns/retrieve/{domain}"), json!({}))
    }

    pub fn create_record(
        &self,
        domain: &str,
        record: &NewRecord,
    ) -> Result<CreateOutcome, ApiError> {
        #[derive(Deserialize)]
        struct CreateResponse {
            #[serde(default)]
            warnings: Vec<String>,
        }

        let response: CreateResponse =
            self.post(&format!("/dns/create/{domain}"), record_body(record, false))?;
        Ok(CreateOutcome {
            message: format!("Created {} record", record.record_type.as_str()),
            warnings: response.warnings,
        })
    }

    pub fn edit_record(
        &self,
        domain: &str,
        id: &str,
        record: &NewRecord,
    ) -> Result<CreateOutcome, ApiError> {
        #[derive(Deserialize)]
        struct BasicResponse {
            #[serde(default)]
            warnings: Vec<String>,
        }

        let response: BasicResponse = self.post(
            &format!("/dns/edit/{domain}/{id}"),
            record_body(record, true),
        )?;
        Ok(CreateOutcome {
            message: "Record updated".to_string(),
            warnings: response.warnings,
        })
    }

    pub fn delete_record(&self, domain: &str, id: &str) -> Result<Vec<String>, ApiError> {
        #[derive(Deserialize)]
        struct BasicResponse {
            #[serde(default)]
            warnings: Vec<String>,
        }

        let response: BasicResponse =
            self.post(&format!("/dns/delete/{domain}/{id}"), json!({}))?;
        Ok(response.warnings)
    }

    pub fn list_dnssec(&self, domain: &str) -> Result<Vec<DnssecEntry>, ApiError> {
        #[derive(Deserialize)]
        struct DnssecValue {
            #[serde(default)]
            alg: String,
            #[serde(rename = "digestType", default)]
            digest_type: String,
            #[serde(default)]
            digest: String,
            #[serde(rename = "pubKey")]
            pub_key: Option<String>,
        }

        #[derive(Deserialize)]
        struct DnssecResponse {
            #[serde(default)]
            records: HashMap<String, DnssecValue>,
        }

        let response: DnssecResponse =
            self.post(&format!("/dns/getDnssecRecords/{domain}"), json!({}))?;
        let mut entries: Vec<DnssecEntry> = response
            .records
            .into_iter()
            .map(|(key_tag, value)| DnssecEntry {
                key_tag,
                alg: value.alg,
                digest_type: value.digest_type,
                digest: value.digest,
                pub_key: value.pub_key,
            })
            .collect();
        entries.sort_by(|a, b| {
            a.key_tag
                .parse::<u16>()
                .unwrap_or(u16::MAX)
                .cmp(&b.key_tag.parse::<u16>().unwrap_or(u16::MAX))
        });
        Ok(entries)
    }

    pub fn create_dnssec(
        &self,
        domain: &str,
        record: &NewDnssec,
    ) -> Result<CreateOutcome, ApiError> {
        #[derive(Deserialize)]
        struct BasicResponse {
            #[serde(default)]
            warnings: Vec<String>,
        }

        let response: BasicResponse = self.post(
            &format!("/dns/createDnssecRecord/{domain}"),
            dnssec_body(record),
        )?;
        Ok(CreateOutcome {
            message: format!("Created DNSSEC record for key tag {}", record.key_tag),
            warnings: response.warnings,
        })
    }

    pub fn delete_dnssec(&self, domain: &str, key_tag: &str) -> Result<Vec<String>, ApiError> {
        #[derive(Deserialize)]
        struct BasicResponse {
            #[serde(default)]
            warnings: Vec<String>,
        }

        let response: BasicResponse = self.post(
            &format!("/dns/deleteDnssecRecord/{domain}/{key_tag}"),
            json!({}),
        )?;
        Ok(response.warnings)
    }

    fn post<T: DeserializeOwned>(&self, path: &str, body: Value) -> Result<T, ApiError> {
        let url = format!("{}{}", self.base, path);
        let response = self
            .http
            .post(&url)
            .header("X-API-Key", &self.api_key)
            .header("X-Secret-API-Key", &self.secret_key)
            .header("Accept", "application/json")
            .json(&body)
            .send()
            .map_err(|err| ApiError::new(format!("Request failed: {err}")))?;

        let http_status = response.status();
        let text = response
            .text()
            .map_err(|err| ApiError::new(format!("Could not read response: {err}")))?;
        let value: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        let api_status = value.get("status").and_then(Value::as_str);

        if !http_status.is_success() || api_status != Some("SUCCESS") {
            let message = value.get("message").and_then(Value::as_str).unwrap_or("");
            let code = value.get("code").and_then(Value::as_str).unwrap_or("");
            let mut detail = if !message.is_empty() {
                message.to_string()
            } else if !text.trim().is_empty() && value.is_null() {
                text.trim().to_string()
            } else {
                http_status
                    .canonical_reason()
                    .unwrap_or("request failed")
                    .to_string()
            };
            if !code.is_empty() {
                detail.push_str(&format!(" ({code})"));
            }
            if http_status == reqwest::StatusCode::TOO_MANY_REQUESTS {
                detail.push_str(" — rate limited; wait a moment and retry");
            }
            return Err(ApiError::new(detail));
        }

        serde_json::from_value(value)
            .map_err(|err| ApiError::new(format!("Unexpected response from Porkbun: {err}")))
    }
}

fn dnssec_body(record: &NewDnssec) -> Value {
    json!({
        "keyTag": record.key_tag,
        "alg": record.alg,
        "digestType": record.digest_type,
        "digest": record.digest,
    })
}

fn record_body(record: &NewRecord, editing: bool) -> Value {
    let mut body = json!({
        "name": record.name,
        "type": record.record_type.as_str(),
        "content": record.content,
        "ttl": record.ttl,
    });

    if record.record_type.needs_priority()
        && let Some(prio) = record.prio
    {
        body["prio"] = json!(prio);
    }

    match &record.notes {
        Some(notes) => body["notes"] = json!(notes),
        // On edit, an empty notes string clears the existing note. On create,
        // omitting the field is the same as no note.
        None if editing => body["notes"] = json!(""),
        None => {}
    }

    body
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(record_type: RecordType) -> NewRecord {
        NewRecord {
            name: "www".to_string(),
            record_type,
            content: "203.0.113.10".to_string(),
            ttl: 600,
            prio: Some(10),
            notes: None,
        }
    }

    #[test]
    fn create_body_omits_priority_for_non_priority_types() {
        let body = record_body(&record(RecordType::A), false);
        assert!(body.get("prio").is_none());
        assert!(body.get("notes").is_none());
        assert_eq!(body["type"], "A");
        assert_eq!(body["ttl"], 600);
    }

    #[test]
    fn create_body_includes_priority_for_mx() {
        let body = record_body(&record(RecordType::Mx), false);
        assert_eq!(body["prio"], 10);
    }

    #[test]
    fn edit_body_clears_notes_when_empty() {
        let body = record_body(&record(RecordType::A), true);
        assert_eq!(body["notes"], "");
    }

    #[test]
    fn edit_body_keeps_notes_when_present() {
        let mut record = record(RecordType::Txt);
        record.notes = Some("hello".to_string());
        let body = record_body(&record, true);
        assert_eq!(body["notes"], "hello");
    }

    #[test]
    fn dnssec_body_uses_api_field_names() {
        let body = dnssec_body(&NewDnssec {
            key_tag: "12345".to_string(),
            alg: "13".to_string(),
            digest_type: "2".to_string(),
            digest: "ABCDEF".to_string(),
        });
        assert_eq!(body["keyTag"], "12345");
        assert_eq!(body["alg"], "13");
        assert_eq!(body["digestType"], "2");
        assert_eq!(body["digest"], "ABCDEF");
    }
}
