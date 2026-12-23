//! Memoizes query embeddings, so tuning runs re-embed nothing.

use std::{collections::HashMap, sync::Mutex};

use ax_embed::{EmbedError, Embedder, Role};

/// Wraps a model and caches every vector it returns.
#[derive(Debug)]
pub struct Cached<E> {
    inner: E,
    vectors: Mutex<HashMap<(bool, String), Vec<f32>>>,
}

impl<E: Embedder> Cached<E> {
    pub fn new(inner: E) -> Self {
        Self {
            inner,
            vectors: Mutex::new(HashMap::new()),
        }
    }
}

impl<E: Embedder> Embedder for Cached<E> {
    fn model_id(&self) -> &str {
        self.inner.model_id()
    }

    fn relevance_floor(&self) -> f32 {
        self.inner.relevance_floor()
    }

    fn dims(&self) -> usize {
        self.inner.dims()
    }

    fn embed(&self, texts: &[&str], role: Role) -> Result<Vec<Vec<f32>>, EmbedError> {
        let is_query = role == Role::Query;
        let missing: Vec<&str> = {
            let cache = self.vectors.lock().expect("cache lock");
            texts
                .iter()
                .copied()
                .filter(|t| !cache.contains_key(&(is_query, (*t).to_owned())))
                .collect()
        };
        if !missing.is_empty() {
            let fresh = self.inner.embed(&missing, role)?;
            let mut cache = self.vectors.lock().expect("cache lock");
            for (text, vector) in missing.into_iter().zip(fresh) {
                cache.insert((is_query, text.to_owned()), vector);
            }
        }
        let cache = self.vectors.lock().expect("cache lock");
        Ok(texts
            .iter()
            .map(|t| cache[&(is_query, (*t).to_owned())].clone())
            .collect())
    }
}
