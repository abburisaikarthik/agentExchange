//! Local ONNX embedding models through fastembed.

use std::{
    path::{Path, PathBuf},
    sync::Mutex,
};

use fastembed::{
    ExternalInitializerFile, InitOptionsUserDefined, Pooling, TextEmbedding, TokenizerFiles,
    UserDefinedEmbeddingModel,
};
use hf_hub::{Repo, RepoType};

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

/// Where a model's files come from. The revision is pinned: weights that
/// change under the same model ID would silently mix two vector spaces.
struct Source {
    repo: &'static str,
    revision: &'static str,
    onnx: &'static str,
    /// An external-data initializer file next to the ONNX graph.
    onnx_data: Option<&'static str>,
}

impl LocalModel {
    /// Stable model ID stored with vectors. It names the pinned revision,
    /// so a model upgrade gets a new ID and everything is re-embedded.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::GraniteSmallEnglishR2 => "local:granite-embedding-small-english-r2:1dc7835ba0cb",
            Self::BgeBaseEnV15 => "local:bge-base-en-v1.5-q:199291fdd1aa",
        }
    }

    const fn source(self) -> Source {
        match self {
            Self::GraniteSmallEnglishR2 => Source {
                repo: "onnx-community/granite-embedding-small-english-r2-ONNX",
                revision: "1dc7835ba0cb9c76a3618d0bf0c427c97671b3c8",
                onnx: "onnx/model.onnx",
                onnx_data: Some("onnx/model.onnx_data"),
            },
            Self::BgeBaseEnV15 => Source {
                repo: "Qdrant/bge-base-en-v1.5-onnx-Q",
                revision: "199291fdd1aa89faf9c20b722dc72ad5e17aa0d0",
                onnx: "model_optimized.onnx",
                onnx_data: None,
            },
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

    /// See [`Embedder::relevance_floor`].
    #[must_use]
    pub const fn relevance_floor(self) -> f32 {
        match self {
            Self::GraniteSmallEnglishR2 => 0.84,
            Self::BgeBaseEnV15 => 0.62,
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
        if let Some(m) = [Self::GraniteSmallEnglishR2, Self::BgeBaseEnV15]
            .into_iter()
            .find(|m| m.id() == name)
        {
            return Some(m);
        }
        match name.trim_start_matches("local:") {
            "granite" | "granite-small-r2" | "granite-embedding-small-english-r2" => {
                Some(Self::GraniteSmallEnglishR2)
            }
            "bge" | "bge-base" | "bge-base-en-v1.5" | "bge-base-en-v1.5-q" => {
                Some(Self::BgeBaseEnV15)
            }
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

/// Whether this CPU runs the prebuilt ONNX Runtime. On x86 it uses AVX2
/// without checking, and would end the process with an illegal instruction.
fn cpu_supported() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("avx2")
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        true
    }
}

fn model_err(e: impl std::fmt::Display) -> EmbedError {
    EmbedError::Model(e.to_string())
}

impl LocalEmbedder {
    /// Load `model`, downloading it into `cache_dir` if needed.
    ///
    /// # Errors
    /// The CPU can't run it, or the download or model load failed.
    pub fn load(model: LocalModel, cache_dir: &Path) -> Result<Self, EmbedError> {
        if !cpu_supported() {
            return Err(model_err(
                "this CPU has no AVX2, which the ONNX models need; use the hashing embedder \
                 (AX_EMBEDDER=hash)",
            ));
        }
        let source = model.source();
        let api =
            hf_hub::api::sync::ApiBuilder::from_cache(hf_hub::Cache::new(cache_dir.to_path_buf()))
                .with_progress(false)
                .build()
                .map_err(model_err)?;
        let repo = api.repo(Repo::with_revision(
            source.repo.to_owned(),
            RepoType::Model,
            source.revision.to_owned(),
        ));
        let read = |name: &str| -> Result<Vec<u8>, EmbedError> {
            let path = repo.get(name).map_err(model_err)?;
            std::fs::read(path).map_err(model_err)
        };
        let mut user = UserDefinedEmbeddingModel::new(
            read(source.onnx)?,
            TokenizerFiles {
                tokenizer_file: read("tokenizer.json")?,
                config_file: read("config.json")?,
                special_tokens_map_file: read("special_tokens_map.json")?,
                tokenizer_config_file: read("tokenizer_config.json")?,
            },
        )
        .with_pooling(Pooling::Cls);
        if let Some(data) = source.onnx_data {
            let file_name = data.rsplit('/').next().unwrap_or(data).to_owned();
            user.external_initializers.push(ExternalInitializerFile {
                file_name,
                buffer: read(data)?,
            });
        }
        let inner = TextEmbedding::try_new_from_user_defined(
            user,
            InitOptionsUserDefined::new().with_max_length(512),
        )
        .map_err(model_err)?;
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

    fn relevance_floor(&self) -> f32 {
        self.model.relevance_floor()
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
        assert!(cosine(&q[0], &docs[0]) > e.relevance_floor());
        assert!(cosine(&q[0], &docs[1]) < e.relevance_floor());
    }
}
