"""Central configuration. Every value can be overridden with an env var
prefixed VH_ (e.g. VH_LLM__MODEL=qwen2.5:7b) or a .env file at project root."""
from pathlib import Path

from pydantic import BaseModel
from pydantic_settings import BaseSettings, SettingsConfigDict

ROOT = Path(__file__).resolve().parent.parent


class LLMConfig(BaseModel):
    provider: str = "ollama"
    base_url: str = "http://127.0.0.1:11434"
    # 3B Q4 model ~1.9 GB: fits a 4 GB RTX 3050 with room for the KV cache.
    model: str = "qwen2.5:3b"
    temperature: float = 0.1
    num_ctx: int = 4096
    timeout_s: float = 180.0
    # Unload model right after the call so GPU memory is free for other work.
    keep_alive: str = "2m"
    enabled: bool = True


class EmbeddingConfig(BaseModel):
    # "sentence-transformers" (local, CPU by default) or "ollama"
    provider: str = "sentence-transformers"
    model: str = "sentence-transformers/all-MiniLM-L6-v2"
    ollama_model: str = "bge-m3"
    device: str = "cpu"  # keep GPU for the LLM


class RAGConfig(BaseModel):
    persist_dir: Path = ROOT / "data" / "chroma"
    chunk_size: int = 900
    chunk_overlap: int = 150
    top_k: int = 5
    collections: dict[str, str] = {"xss": "vh_xss", "sqli": "vh_sqli", "idor": "vh_idor"}


class MLConfig(BaseModel):
    model_path: Path = ROOT / "models" / "observation_classifier.joblib"
    metrics_path: Path = ROOT / "models" / "observation_classifier_metrics.json"
    dataset_path: Path = ROOT / "datasets" / "ml" / "observations.jsonl"
    test_size: float = 0.25
    random_state: int = 42
    min_confidence: float = 0.45  # below -> "unknown"


class SafetyConfig(BaseModel):
    default_rate_limit_rps: float = 2.0
    default_max_requests: int = 150
    default_timeout_s: float = 15.0
    max_body_bytes: int = 2_000_000
    max_crawl_pages: int = 30
    user_agent: str = "VulnHunter-AI/1.0 (authorized security testing)"


class ZAPConfig(BaseModel):
    base_url: str = "http://127.0.0.1:8090"
    api_key: str = ""
    enabled: bool = False


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VH_", env_nested_delimiter="__",
                                      env_file=ROOT / ".env", extra="ignore")
    db_path: Path = ROOT / "data" / "vulnhunter.db"
    evidence_dir: Path = ROOT / "data" / "evidence"
    audit_log: Path = ROOT / "data" / "audit.log"
    datasets_dir: Path = ROOT / "datasets"
    skills_dir: Path = ROOT / "backend" / "skills"
    cors_origins: list[str] = ["http://localhost:4200", "http://127.0.0.1:4200"]
    llm: LLMConfig = LLMConfig()
    embedding: EmbeddingConfig = EmbeddingConfig()
    rag: RAGConfig = RAGConfig()
    ml: MLConfig = MLConfig()
    safety: SafetyConfig = SafetyConfig()
    zap: ZAPConfig = ZAPConfig()


settings = Settings()
for d in (settings.db_path.parent, settings.evidence_dir, settings.rag.persist_dir,
          settings.ml.model_path.parent):
    d.mkdir(parents=True, exist_ok=True)
