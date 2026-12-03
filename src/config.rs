use std::env;
use std::fs;
use std::path::{Path, PathBuf};

pub const DEFAULT_BASE_URL: &str = "https://api.porkbun.com/api/json/v3";
pub const DEFAULT_TTL: u32 = 600;
pub const DEFAULT_TIMEOUT_SECS: u64 = 20;

pub const SAMPLE_CONFIG: &str = r#"# Porkbun API credentials. Create a key at https://porkbun.com/account/api
api_key = "pk1_your_public_key"
secret_key = "sk1_your_secret_key"

# Optional settings (defaults shown).
# base_url = "https://api.porkbun.com/api/json/v3"
# default_ttl = 600
# timeout_secs = 20
"#;

#[derive(Debug, Clone)]
pub struct Config {
    pub api_key: String,
    pub secret_key: String,
    pub base_url: String,
    pub default_ttl: u32,
    pub timeout_secs: u64,
    pub path: PathBuf,
}

#[derive(Debug, Default, serde::Deserialize)]
struct FileConfig {
    api_key: Option<String>,
    secret_key: Option<String>,
    base_url: Option<String>,
    default_ttl: Option<u32>,
    timeout_secs: Option<u64>,
}

impl Config {
    pub fn load(explicit: Option<&Path>) -> Result<Self, String> {
        let path = config_path(explicit)?;
        let raw = fs::read_to_string(&path).map_err(|err| {
            format!(
                "Could not read config file {}: {err}\n\nCreate it with:\n\n{SAMPLE_CONFIG}",
                path.display()
            )
        })?;
        Self::from_toml_with(&raw, path, |key| env::var(key).ok())
    }

    fn from_toml_with(
        raw: &str,
        path: PathBuf,
        get_env: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, String> {
        let file: FileConfig = toml::from_str(raw)
            .map_err(|err| format!("Invalid TOML in {}: {err}", path.display()))?;

        let pick = |env_key: &str, file_value: Option<String>| -> Option<String> {
            get_env(env_key)
                .filter(|value| !value.trim().is_empty())
                .or(file_value)
        };

        let api_key = pick("PORKBUN_API_KEY", file.api_key)
            .unwrap_or_default()
            .trim()
            .to_string();
        let secret_key = pick("PORKBUN_SECRET_KEY", file.secret_key)
            .unwrap_or_default()
            .trim()
            .to_string();

        if api_key.is_empty() {
            return Err(format!(
                "`api_key` is missing in {}. Add it like:\n\n{SAMPLE_CONFIG}",
                path.display()
            ));
        }
        if secret_key.is_empty() {
            return Err(format!(
                "`secret_key` is missing in {}. Add it like:\n\n{SAMPLE_CONFIG}",
                path.display()
            ));
        }

        let base_url = pick("PORKBUN_API_BASE", file.base_url)
            .unwrap_or_else(|| DEFAULT_BASE_URL.to_string())
            .trim()
            .trim_end_matches('/')
            .to_string();
        let base_url = if base_url.is_empty() {
            DEFAULT_BASE_URL.to_string()
        } else {
            base_url
        };

        Ok(Self {
            api_key,
            secret_key,
            base_url,
            default_ttl: file.default_ttl.unwrap_or(DEFAULT_TTL),
            timeout_secs: file.timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS).max(1),
            path,
        })
    }

    #[cfg(unix)]
    pub fn permission_warning(&self) -> Option<String> {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&self.path).ok()?.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            Some(format!(
                "{} is accessible by other users (mode {mode:o}); run `chmod 600 {}`",
                self.path.display(),
                self.path.display()
            ))
        } else {
            None
        }
    }

    #[cfg(not(unix))]
    pub fn permission_warning(&self) -> Option<String> {
        None
    }
}

pub fn config_path(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(path) = explicit {
        return Ok(path.to_path_buf());
    }
    if let Ok(path) = env::var("PORKBUN_TUI_CONFIG")
        && !path.trim().is_empty()
    {
        return Ok(PathBuf::from(path));
    }
    let dir = dirs::config_dir()
        .ok_or_else(|| "Could not determine the user config directory".to_string())?;
    Ok(dir.join("porkbun-tui").join("config.toml"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(raw: &str) -> Result<Config, String> {
        Config::from_toml_with(raw, PathBuf::from("/tmp/porkbun-tui-test.toml"), |_| None)
    }

    #[test]
    fn parses_minimal_config() {
        let config = parse("api_key = \"pk1_test\"\nsecret_key = \"sk1_test\"\n").unwrap();
        assert_eq!(config.api_key, "pk1_test");
        assert_eq!(config.secret_key, "sk1_test");
        assert_eq!(config.base_url, DEFAULT_BASE_URL);
        assert_eq!(config.default_ttl, DEFAULT_TTL);
        assert_eq!(config.timeout_secs, DEFAULT_TIMEOUT_SECS);
    }

    #[test]
    fn trims_base_url_and_keys() {
        let config = parse(
            "api_key = \"  pk1_test  \"\nsecret_key = \" sk1_test \"\nbase_url = \"http://localhost:8080/api/\"\n",
        )
        .unwrap();
        assert_eq!(config.api_key, "pk1_test");
        assert_eq!(config.secret_key, "sk1_test");
        assert_eq!(config.base_url, "http://localhost:8080/api");
    }

    #[test]
    fn rejects_missing_secret() {
        let error = parse("api_key = \"pk1_test\"\n").unwrap_err();
        assert!(error.contains("secret_key"), "{error}");
    }

    #[test]
    fn rejects_empty_api_key() {
        let error = parse("api_key = \"   \"\nsecret_key = \"sk1_test\"\n").unwrap_err();
        assert!(error.contains("api_key"), "{error}");
    }

    #[test]
    fn environment_overrides_file() {
        let config = Config::from_toml_with(
            "api_key = \"file-key\"\nsecret_key = \"file-secret\"\n",
            PathBuf::from("/tmp/porkbun-tui-test.toml"),
            |key| match key {
                "PORKBUN_API_KEY" => Some("env-key".to_string()),
                "PORKBUN_SECRET_KEY" => Some("env-secret".to_string()),
                _ => None,
            },
        )
        .unwrap();
        assert_eq!(config.api_key, "env-key");
        assert_eq!(config.secret_key, "env-secret");
    }

    #[test]
    fn rejects_invalid_toml() {
        let error = parse("api_key = [").unwrap_err();
        assert!(error.contains("Invalid TOML"), "{error}");
    }
}
