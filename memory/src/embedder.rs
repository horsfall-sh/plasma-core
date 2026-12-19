// SPDX-License-Identifier: AGPL-3.0-only

//! Embedding behind a trait so Branch A (Spin AI host) and Branch B
//! (external Ollama, current) are swappable without touching the pipeline.

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use http_body_util::BodyExt;
use spin_sdk::http::{FullBody, send};

pub trait Embedder {
    async fn embed(&self, text: &str) -> Result<Vec<f32>>;
}

/// Branch B: EmbeddingGemma served by Ollama, reached via Spin outbound HTTP.
/// Reachability is gated by `allowed_outbound_hosts` in spin.toml.
pub struct OllamaEmbedder {
    pub base_url: String,
    pub model: String,
    pub expected_dim: usize,
}

impl Embedder for OllamaEmbedder {
    async fn embed(&self, text: &str) -> Result<Vec<f32>> {
        let payload = serde_json::json!({ "model": self.model, "input": text });
        let req = http::Request::builder()
            .method("POST")
            .uri(format!("{}/api/embed", self.base_url))
            .header("content-type", "application/json")
            .body(FullBody::new(Bytes::from(serde_json::to_vec(&payload)?)))
            .context("build embed request")?;

        let resp = send(req).await.context("outbound embed call failed")?;
        let status = resp.status();
        if status != http::StatusCode::OK {
            bail!("embedder returned HTTP {}", status.as_u16());
        }
        let body = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| anyhow!("read embed body: {e:?}"))?
            .to_bytes();
        let v: serde_json::Value =
            serde_json::from_slice(body.as_ref()).context("embed response not JSON")?;
        let arr = v
            .get("embeddings")
            .and_then(|e| e.get(0))
            .and_then(|e| e.as_array())
            .context("embed response missing embeddings[0]")?;
        let vec: Vec<f32> = arr.iter().filter_map(|n| n.as_f64().map(|f| f as f32)).collect();
        if vec.len() != self.expected_dim {
            bail!("embedding dim {} != expected {}", vec.len(), self.expected_dim);
        }
        Ok(vec)
    }
}
