"""
NLP Vectorizer
==============
Converts log messages into numerical vectors using:
  - TF-IDF (sklearn)
  - Word2Vec (gensim)
  - Sentence-BERT (sentence-transformers) [optional]

Provides a unified `embed()` interface.
"""

import os
import pickle
from typing import List, Optional, Tuple

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer

import yaml


class LogVectorizer:
    """Multi-method text vectorizer for security log messages."""

    def __init__(self, config_path: str = "config.yaml"):
        with open(config_path, "r") as f:
            cfg = yaml.safe_load(f)
        nlp_cfg = cfg["nlp"]

        self.tfidf_max_features = nlp_cfg["tfidf_max_features"]
        self.tfidf_ngram_range = tuple(nlp_cfg["tfidf_ngram_range"])
        self.w2v_dim = nlp_cfg["word2vec_dim"]
        self.w2v_window = nlp_cfg["word2vec_window"]
        self.w2v_min_count = nlp_cfg["word2vec_min_count"]
        self.use_bert = nlp_cfg.get("use_bert", False)
        self.bert_model_name = nlp_cfg.get("bert_model", "all-MiniLM-L6-v2")

        self.models_dir = cfg["paths"]["models_dir"]
        os.makedirs(self.models_dir, exist_ok=True)

        # Models (lazy-initialized)
        self._tfidf: Optional[TfidfVectorizer] = None
        self._w2v = None
        self._bert_model = None

    # ------------------------------------------------------------------
    # TF-IDF
    # ------------------------------------------------------------------
    def fit_tfidf(self, texts: List[str]) -> np.ndarray:
        """Fit TF-IDF model and return vectors."""
        self._tfidf = TfidfVectorizer(
            max_features=self.tfidf_max_features,
            ngram_range=self.tfidf_ngram_range,
            sublinear_tf=True,
            min_df=2,
            max_df=0.95,
        )
        vectors = self._tfidf.fit_transform(texts).toarray()
        # Save model
        with open(os.path.join(self.models_dir, "tfidf_model.pkl"), "wb") as f:
            pickle.dump(self._tfidf, f)
        print(f"[Vectorizer] TF-IDF fitted: {vectors.shape}")
        return vectors

    def transform_tfidf(self, texts: List[str]) -> np.ndarray:
        """Transform texts using fitted TF-IDF."""
        if self._tfidf is None:
            path = os.path.join(self.models_dir, "tfidf_model.pkl")
            with open(path, "rb") as f:
                self._tfidf = pickle.load(f)
        return self._tfidf.transform(texts).toarray()

    # ------------------------------------------------------------------
    # Word2Vec
    # ------------------------------------------------------------------
    def fit_word2vec(self, tokenized_texts: List[List[str]]) -> np.ndarray:
        """Fit Word2Vec and return document-level vectors (mean pooling)."""
        from gensim.models import Word2Vec

        self._w2v = Word2Vec(
            sentences=tokenized_texts,
            vector_size=self.w2v_dim,
            window=self.w2v_window,
            min_count=self.w2v_min_count,
            workers=4,
            epochs=20,
        )
        self._w2v.save(os.path.join(self.models_dir, "word2vec.model"))

        vectors = np.array([self._doc_vector_w2v(t) for t in tokenized_texts])
        print(f"[Vectorizer] Word2Vec fitted: {vectors.shape}")
        return vectors

    def _doc_vector_w2v(self, tokens: List[str]) -> np.ndarray:
        """Average word vectors to get document vector."""
        vecs = [
            self._w2v.wv[t] for t in tokens
            if t in self._w2v.wv
        ]
        if not vecs:
            return np.zeros(self.w2v_dim)
        return np.mean(vecs, axis=0)

    def transform_word2vec(self, tokenized_texts: List[List[str]]) -> np.ndarray:
        """Transform tokenized texts using fitted Word2Vec."""
        if self._w2v is None:
            from gensim.models import Word2Vec
            path = os.path.join(self.models_dir, "word2vec.model")
            self._w2v = Word2Vec.load(path)
        return np.array([self._doc_vector_w2v(t) for t in tokenized_texts])

    # ------------------------------------------------------------------
    # Sentence-BERT (optional)
    # ------------------------------------------------------------------
    def fit_bert(self, texts: List[str]) -> np.ndarray:
        """Encode texts using pre-trained sentence-BERT (no fine-tuning)."""
        if self._bert_model is None:
            from sentence_transformers import SentenceTransformer
            self._bert_model = SentenceTransformer(self.bert_model_name)
        vectors = self._bert_model.encode(
            texts, show_progress_bar=True, batch_size=64
        )
        print(f"[Vectorizer] BERT encoded: {vectors.shape}")
        return vectors

    # ------------------------------------------------------------------
    # unified interface
    # ------------------------------------------------------------------
    def embed(self, texts: List[str],
              tokenized: Optional[List[List[str]]] = None,
              method: str = "tfidf") -> np.ndarray:
        """
        Unified embedding interface.

        Args:
            texts: Raw text log messages.
            tokenized: Pre-tokenized texts (required for word2vec).
            method: 'tfidf', 'word2vec', or 'bert'.

        Returns:
            np.ndarray of shape (n_samples, embedding_dim).
        """
        if method == "tfidf":
            return self.fit_tfidf(texts)
        elif method == "word2vec":
            if tokenized is None:
                raise ValueError("word2vec requires pre-tokenized texts")
            return self.fit_word2vec(tokenized)
        elif method == "bert":
            return self.fit_bert(texts)
        else:
            raise ValueError(f"Unknown method: {method}")

    def get_combined_embeddings(self, texts: List[str],
                                tokenized: List[List[str]]) -> np.ndarray:
        """Concatenate TF-IDF + Word2Vec embeddings for richer representation."""
        tfidf_vecs = self.fit_tfidf(texts)
        w2v_vecs = self.fit_word2vec(tokenized)
        combined = np.hstack([tfidf_vecs, w2v_vecs])
        print(f"[Vectorizer] Combined embeddings: {combined.shape}")
        return combined
