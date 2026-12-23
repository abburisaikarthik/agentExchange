//! Text embedding providers for search (ADR-0016).
//!
//! [`Embedder`] is the extension point: the hub stores vectors per
//! [`Embedder::model_id`], so switching models means re-embedding, never
//! mixing. Two providers ship:
//! - [`LocalEmbedder`] (feature `local`, default): an ONNX model run on the
//!   CPU through fastembed. Weights are downloaded from Hugging Face into a
//!   cache directory on first use.
//! - [`HashEmbedder`]: deterministic feature hashing over words and
//!   character trigrams. No model and no download, so tests and
//!   development hubs can exercise the vector pass anywhere.

#[cfg(feature = "local")]
mod local;

use std::fmt;

use sha2::{Digest, Sha256};

#[cfg(feature = "local")]
pub use local::{LocalEmbedder, LocalModel, default_cache_dir};

/// Whether text is a search query or an indexed document. Many retrieval
/// models embed the two differently (an instruction prefix on queries).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// A search query.
    Query,
    /// A stored document.
    Document,
}

/// An embedding failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum EmbedError {
    /// The model could not be downloaded or loaded.
    #[error("model unavailable: {0}")]
    Model(String),
    /// Inference failed.
    #[error("inference failed: {0}")]
    Inference(String),
}

/// A text embedding model.
pub trait Embedder: Send + Sync + fmt::Debug {
    /// Stable identifier, stored next to every vector (for example
    /// `local:granite-embedding-small-english-r2:1dc7835ba0cb`).
    fn model_id(&self) -> &str;

    /// Vector dimensions.
    fn dims(&self) -> usize;

    /// The cosine similarity below which a document has nothing to do with a
    /// query. Models spread similarities differently, so each has its own,
    /// from the retrieval eval's floor table (`ax-eval --floors`, ADR-0016).
    /// The default keeps everything.
    fn relevance_floor(&self) -> f32 {
        f32::NEG_INFINITY
    }

    /// Embed texts. Vectors are L2-normalized, so cosine similarity is a
    /// dot product.
    ///
    /// # Errors
    /// The model failed to load or run.
    fn embed(&self, texts: &[&str], role: Role) -> Result<Vec<Vec<f32>>, EmbedError>;
}

/// Scale a vector to unit length (no-op for the zero vector).
pub fn normalize(v: &mut [f32]) {
    let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm > 0.0 {
        for x in v {
            *x /= norm;
        }
    }
}

/// Cosine similarity of two unit vectors.
#[must_use]
pub fn cosine(a: &[f32], b: &[f32]) -> f32 {
    a.iter().zip(b).map(|(x, y)| x * y).sum()
}

/// Deterministic feature-hashing embedder. Words and character trigrams
/// are hashed into signed buckets; similar wording gives similar vectors.
/// Useful for tests and as a zero-setup fallback, not for quality.
#[derive(Debug, Clone)]
pub struct HashEmbedder {
    dims: usize,
    id: String,
}

impl HashEmbedder {
    /// A hashing embedder with `dims` dimensions.
    ///
    /// # Panics
    /// `dims` is zero.
    #[must_use]
    pub fn new(dims: usize) -> Self {
        assert!(dims > 0, "dims must be positive");
        Self {
            dims,
            id: format!("hash-v1-{dims}"),
        }
    }

    fn add(&self, v: &mut [f32], feature: &str, weight: f32) {
        let h = Sha256::digest(feature.as_bytes());
        let bucket = u64::from_le_bytes(h[..8].try_into().unwrap_or_default());
        #[allow(clippy::cast_possible_truncation)]
        let i = (bucket % self.dims as u64) as usize;
        let sign = if h[8] & 1 == 0 { 1.0 } else { -1.0 };
        v[i] += sign * weight;
    }
}

impl Embedder for HashEmbedder {
    fn model_id(&self) -> &str {
        &self.id
    }

    /// Fewer dimensions collide more, so this holds for the hub's 256 and up.
    fn relevance_floor(&self) -> f32 {
        if self.dims >= 256 {
            0.28
        } else {
            f32::NEG_INFINITY
        }
    }

    fn dims(&self) -> usize {
        self.dims
    }

    fn embed(&self, texts: &[&str], _role: Role) -> Result<Vec<Vec<f32>>, EmbedError> {
        Ok(texts
            .iter()
            .map(|t| {
                let mut v = vec![0.0; self.dims];
                let lower = t.to_lowercase();
                for word in lower
                    .split(|c: char| !c.is_alphanumeric() && c != '_')
                    .filter(|w| !w.is_empty())
                {
                    self.add(&mut v, &format!("w:{word}"), 1.0);
                    let chars: Vec<char> = format!(" {word} ").chars().collect();
                    for tri in chars.windows(3) {
                        self.add(
                            &mut v,
                            &format!("t:{}", tri.iter().collect::<String>()),
                            0.5,
                        );
                    }
                }
                normalize(&mut v);
                v
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_embedder_is_deterministic_and_normalized() {
        let e = HashEmbedder::new(64);
        let a = e
            .embed(&["No module named 'distutils'"], Role::Query)
            .unwrap();
        let b = e
            .embed(&["No module named 'distutils'"], Role::Document)
            .unwrap();
        assert_eq!(a, b);
        let norm: f32 = a[0].iter().map(|x| x * x).sum();
        assert!((norm - 1.0).abs() < 1e-5);
        assert_eq!(e.model_id(), "hash-v1-64");
        assert!(e.relevance_floor() < -1.0, "not measured, so no floor");
    }

    #[test]
    fn hash_embedder_ranks_overlap_higher() {
        let e = HashEmbedder::new(256);
        let v = e
            .embed(
                &[
                    "ModuleNotFoundError: No module named 'distutils'",
                    "python 3.12 distutils module missing",
                    "docker build fails: no space left on device",
                ],
                Role::Document,
            )
            .unwrap();
        assert!(cosine(&v[0], &v[1]) > cosine(&v[0], &v[2]));
        assert!(cosine(&v[0], &v[1]) > e.relevance_floor());
        assert!(cosine(&v[0], &v[2]) < e.relevance_floor());
    }

    #[test]
    fn empty_text_is_the_zero_vector() {
        let e = HashEmbedder::new(8);
        assert_eq!(e.embed(&[""], Role::Query).unwrap()[0], vec![0.0; 8]);
    }
}
