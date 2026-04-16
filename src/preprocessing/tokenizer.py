"""
Log Tokenizer
=============
NLP preprocessing pipeline for log messages:
  - Tokenization (NLTK)
  - Stop-word removal
  - Lemmatization
  - Log-specific normalization (IP masking, path collapsing)
"""

import re
from typing import List

import nltk

# Ensure required NLTK data is available
for _res in ["punkt", "punkt_tab", "stopwords", "wordnet"]:
    try:
        nltk.data.find(f"tokenizers/{_res}" if "punkt" in _res else f"corpora/{_res}")
    except LookupError:
        nltk.download(_res, quiet=True)

from nltk.corpus import stopwords
from nltk.stem import WordNetLemmatizer
from nltk.tokenize import word_tokenize


class LogTokenizer:
    """NLP-aware tokenizer customized for security log messages."""

    IP_PATTERN = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
    PORT_PATTERN = re.compile(r"\b\d{4,5}\b")
    PATH_PATTERN = re.compile(r"/[\w/\-_.]+")
    HEX_PATTERN = re.compile(r"\b0x[0-9a-fA-F]+\b")
    NUMBER_PATTERN = re.compile(r"\b\d+\b")

    # Security-specific stop words to keep (not remove)
    SECURITY_KEEP = {
        "failed", "error", "denied", "rejected", "invalid",
        "attack", "dropped", "blocked", "unauthorized", "suspicious",
        "alert", "warning", "critical", "malicious", "exploit",
    }

    def __init__(self, mask_ips: bool = True, mask_ports: bool = True,
                 mask_paths: bool = True, lower: bool = True):
        self.mask_ips = mask_ips
        self.mask_ports = mask_ports
        self.mask_paths = mask_paths
        self.lower = lower
        self.lemmatizer = WordNetLemmatizer()
        self.stop_words = set(stopwords.words("english")) - self.SECURITY_KEEP

    def normalize(self, text: str) -> str:
        """Apply log-specific normalizations before tokenization."""
        if self.mask_ips:
            text = self.IP_PATTERN.sub("IP_ADDR", text)
        if self.mask_paths:
            text = self.PATH_PATTERN.sub("FILE_PATH", text)
        if self.mask_ports:
            text = self.PORT_PATTERN.sub("PORT_NUM", text)
        text = self.HEX_PATTERN.sub("HEX_VAL", text)
        if self.lower:
            text = text.lower()
        return text

    def tokenize(self, text: str) -> List[str]:
        """Full tokenization pipeline: normalize → tokenize → filter → lemmatize."""
        text = self.normalize(text)
        tokens = word_tokenize(text)

        # Filter stop words and short tokens
        tokens = [
            t for t in tokens
            if t not in self.stop_words and len(t) > 1 and t.isalpha()
            or t in ("IP_ADDR", "FILE_PATH", "PORT_NUM", "HEX_VAL")
            or t.startswith("ip_") or t.startswith("port_")
        ]

        # Lemmatize
        tokens = [self.lemmatizer.lemmatize(t) for t in tokens]
        return tokens

    def tokenize_batch(self, texts: List[str]) -> List[List[str]]:
        """Tokenize a batch of log messages."""
        return [self.tokenize(t) for t in texts]

    def tokens_to_string(self, tokens: List[str]) -> str:
        """Join tokens back into a single string."""
        return " ".join(tokens)
