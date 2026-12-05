//! Local ONNX embedding models through fastembed.

use std::{
    path::{Path, PathBuf},
    sync::Mutex,
};

use fastembed::{
    EmbeddingModel, ExternalInitializerFile, InitOptionsUserDefined, Pooling, TextEmbedding,
    TextInitOptions, TokenizerFiles, UserDefinedEmbeddingModel,
};

use crate::{EmbedError, Embedder, Role, normalize};

/// Local models measured in the M0 search spike (ADR-0016).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum LocalModel {
    /// IBM `granite-embedding-small-english-r2` (384 dims, Apache-2.0).
    /// Ranked as well as the best model and separated false hits best.
    #[default]
    GraniteSmallEnglishR2,
    /// BAAI `bge-base-en-v1.5`, quantized (768 dims, MIT).
    BgeBaseEnV15,
}

const BGE_QUERY: &str = "Represent this sentence for searching relevant passages: ";
const GRANITE_REPO: &str = "onnx-community/granite-embedding-small-english-r2-ONNX";

impl LocalModel {
    /// Stable model ID stored with vectors.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::GraniteSmallEnglishR2 => "local:granite-embedding-small-english-r2",
            Self::BgeBaseEnV15 => "local:bge-base-en-v1.5-q",
        }
    }

    /// Vector dimensions.
    #[must_use]
    pub const fn dims(self) -> usize {
        match self {
            Self::GraniteSmallEnglishR2 => 384,
            Self::BgeBaseEnV15 => 768,
        }
    }

    const fn query_prefix(self) -> &'static str {
        match self {
            Self::GraniteSmallEnglishR2 => "",
            Self::BgeBaseEnV15 => BGE_QUERY,
        }
    }

    /// Parse a model name (`granite-small-r2`, `bge-base`, or an ID).
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name.trim_start_matches("local:") {
            "granite" | "granite-small-r2" | "granite-embedding-small-english-r2" => {
                Some(Self::GraniteSmallEnglishR2)
            }
            "bge-base" | "bge-base-en-v1.5" | "bge-base-en-v1.5-q" => Some(Self::BgeBaseEnV15),
            _ => None,
        }
    }
}

/// The default model cache: `$AX_MODEL_CACHE`, else a per-user cache
/// directory (`%LOCALAPPDATA%\agentexchange\models` on Windows,
/// `$XDG_CACHE_HOME/agentexchange/models` or `~/.cache/agentexchange/models`
/// elsewhere).
#[must_use]
pub fn default_cache_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("AX_MODEL_CACHE") {
        return PathBuf::from(dir);
    }
    let base = std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("XDG_CACHE_HOME"))
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("agentexchange").join("models")
}

/// A local ONNX embedding model.
pub struct LocalEmbedder {
    model: LocalModel,
    inner: Mutex<TextEmbedding>,
}

impl std::fmt::Debug for LocalEmbedder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalEmbedder")
            .field("model", &self.model)
            .finish_non_exhaustive()
    }
}

fn model_err(e: impl std::fmt::Display) -> EmbedError {
    EmbedError::Model(e.to_string())
}

impl LocalEmbedder {
    /// Load `model`, downloading it into `cache_dir` if needed.
    ///
    /// # Errors
    /// The download or model load failed.
    pub fn load(model: LocalModel, cache_dir: &Path) -> Result<Self, EmbedError> {
        let inner = match model {
            LocalModel::BgeBaseEnV15 => TextEmbedding::try_new(
                TextInitOptions::new(EmbeddingModel::BGEBaseENV15Q)
                    .with_cache_dir(cache_dir.to_path_buf())
                    .with_show_download_progress(false),
            )
            .map_err(model_err)?,
            LocalModel::GraniteSmallEnglishR2 => {
                let api = hf_hub::api::sync::ApiBuilder::from_cache(hf_hub::Cache::new(
                    cache_dir.to_path_buf(),
                ))
                .with_progress(false)
                .build()
                .map_err(model_err)?;
                let repo = api.model(GRANITE_REPO.to_owned());
                let read = |name: &str| -> Result<Vec<u8>, EmbedError> {
                    let path = repo.get(name).map_err(model_err)?;
                    std::fs::read(path).map_err(model_err)
                };
                let mut user = UserDefinedEmbeddingModel::new(
                    read("onnx/model.onnx")?,
                    TokenizerFiles {
                        tokenizer_file: read("tokenizer.json")?,
                        config_file: read("config.json")?,
                        special_tokens_map_file: read("special_tokens_map.json")?,
                        tokenizer_config_file: read("tokenizer_config.json")?,
                    },
                )
                .with_pooling(Pooling::Cls);
                user.external_initializers.push(ExternalInitializerFile {
                    file_name: "model.onnx_data".to_owned(),
                    buffer: read("onnx/model.onnx_data")?,
                });
                TextEmbedding::try_new_from_user_defined(
                    user,
                    InitOptionsUserDefined::new().with_max_length(512),
                )
                .map_err(model_err)?
            }
        };
        Ok(Self {
            model,
            inner: Mutex::new(inner),
        })
    }

    /// The loaded model.
    #[must_use]
    pub const fn model(&self) -> LocalModel {
        self.model
    }
}

impl Embedder for LocalEmbedder {
    fn model_id(&self) -> &str {
        self.model.id()
    }

    fn dims(&self) -> usize {
        self.model.dims()
    }

    fn embed(&self, texts: &[&str], role: Role) -> Result<Vec<Vec<f32>>, EmbedError> {
        let prefix = match role {
            Role::Query => self.model.query_prefix(),
            Role::Document => "",
        };
        let inputs: Vec<String> = texts.iter().map(|t| format!("{prefix}{t}")).collect();
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| EmbedError::Inference("model lock poisoned".into()))?;
        let mut out = inner
            .embed(&inputs, None)
            .map_err(|e| EmbedError::Inference(e.to_string()))?;
        for v in &mut out {
            normalize(v);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cosine;

    /// Downloads a model; runs only when `AX_MODEL_CACHE` is set.
    #[test]
    fn granite_loads_and_ranks() {
        if std::env::var_os("AX_MODEL_CACHE").is_none() {
            eprintln!("skipping: AX_MODEL_CACHE not set");
            return;
        }
        let e = LocalEmbedder::load(LocalModel::GraniteSmallEnglishR2, &default_cache_dir())
            .expect("load granite");
        let docs = e
            .embed(
                &[
                    "ModuleNotFoundError: No module named 'distutils' on Python 3.12",
                    "docker build fails: no space left on device",
                ],
                Role::Document,
            )
            .unwrap();
        let q = e
            .embed(&["python 3.12 cannot import distutils"], Role::Query)
            .unwrap();
        assert_eq!(q[0].len(), 384);
        assert!(cosine(&q[0], &docs[0]) > cosine(&q[0], &docs[1]));
    }
}
