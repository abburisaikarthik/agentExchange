//! The CLI's saved settings: the hub URL and the owner's credentials (an
//! owner token, and for a device sign-in its refresh token).
//!
//! The file is TOML, written atomically and readable only by its owner on
//! Unix (the user profile is private on Windows). Agent keys never go here:
//! they belong in each harness's MCP configuration.

use std::{
    io::Write as _,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

/// A config file problem.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// Reading or writing failed.
    #[error("{path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// Why.
        source: std::io::Error,
    },
    /// The file is not valid config TOML.
    #[error("{path}: {source}")]
    Parse {
        /// The file.
        path: PathBuf,
        /// Why.
        source: toml::de::Error,
    },
    /// No config directory on this system; pass `--config`.
    #[error("no config directory found; pass --config or set AX_CONFIG")]
    NoDir,
}

/// Saved settings.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Hub URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub: Option<String>,
    /// Owner token (`axo_…`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_token: Option<String>,
    /// When the owner token expires (Unix seconds), for device sign-ins:
    /// the CLI refreshes it shortly before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_token_expires: Option<u64>,
    /// The device grant's refresh token (`axr_…`); it changes on every
    /// refresh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("hub", &self.hub)
            .field("owner_token", &self.owner_token.as_ref().map(|_| "<set>"))
            .field("owner_token_expires", &self.owner_token_expires)
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<set>"),
            )
            .finish()
    }
}

impl Config {
    /// `agentexchange/config.toml` in the user's config directory.
    ///
    /// # Errors
    /// [`ConfigError::NoDir`] if the system has no config directory.
    pub fn default_path() -> Result<PathBuf, ConfigError> {
        dirs::config_dir()
            .map(|d| d.join("agentexchange").join("config.toml"))
            .ok_or(ConfigError::NoDir)
    }

    /// Load `path`; a missing file is an empty config.
    ///
    /// # Errors
    /// Unreadable or invalid files.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        match std::fs::read_to_string(path) {
            Ok(text) => toml::from_str(&text).map_err(|source| ConfigError::Parse {
                path: path.to_owned(),
                source,
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(source) => Err(ConfigError::Io {
                path: path.to_owned(),
                source,
            }),
        }
    }

    /// Save to `path`: write a new private temporary file beside it (a
    /// random name, created exclusively, readable only by you on Unix), then
    /// rename it over the old one.
    ///
    /// # Errors
    /// Write failures.
    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        let io = |source| ConfigError::Io {
            path: path.to_owned(),
            source,
        };
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            create_private_dir(dir).map_err(io)?;
        }
        let text = toml::to_string(self).unwrap_or_default();
        let dir = match path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        let mut file = tempfile::Builder::new()
            .prefix(".config.")
            .suffix(".tmp")
            .tempfile_in(dir)
            .map_err(io)?;
        let w = file.as_file_mut();
        w.write_all(b"# Written by `ax login`. Keep it private: it holds an owner token.\n")
            .and_then(|()| w.write_all(text.as_bytes()))
            .and_then(|()| w.sync_all())
            .map_err(io)?;
        file.persist(path).map(drop).map_err(|e| io(e.error))
    }
}

fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saves_and_loads_privately() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("config.toml");
        assert_eq!(Config::load(&path).unwrap(), Config::default());
        let config = Config {
            hub: Some("https://hub.example".into()),
            owner_token: Some("axo_secret".into()),
            owner_token_expires: Some(1_800_000_000),
            refresh_token: Some("axr_secret".into()),
        };
        config.save(&path).unwrap();
        assert_eq!(Config::load(&path).unwrap(), config);
        assert!(!format!("{config:?}").contains("_secret"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Saving again replaces the file.
        Config::default().save(&path).unwrap();
        assert_eq!(Config::load(&path).unwrap(), Config::default());
        // Only the config is left: the temporary file was renamed.
        let names: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["config.toml"]);
    }

    /// A config file someone else could read is replaced by a private one:
    /// the token is written to a new file, never into the old one.
    #[cfg(unix)]
    #[test]
    fn saving_replaces_a_readable_file() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        Config {
            owner_token: Some("axo_secret".into()),
            ..Config::default()
        }
        .save(&path)
        .unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn unknown_keys_are_errors() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "hub = \"x\"\ntoken = \"y\"\n").unwrap();
        assert!(matches!(
            Config::load(&path),
            Err(ConfigError::Parse { .. })
        ));
    }
}
