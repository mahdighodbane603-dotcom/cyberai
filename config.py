"""Configuration CyberAI — chargée depuis .env"""
import os
from dotenv import load_dotenv

load_dotenv()


class CyberAIConfig:
    def __init__(self):
        # ---- API / serveur ----
        self.api_host = os.getenv("API_HOST", "127.0.0.1")
        self.api_port = int(os.getenv("API_PORT", os.getenv("PORT", "8000")))
        self.log_level = os.getenv("LOG_LEVEL", "INFO")

        # ---- LLM (Groq) ----
        self.groq_api_key = os.getenv("GROQ_API_KEY", "")
        self.groq_model = os.getenv(
            "GROQ_MODEL", os.getenv("LLM_MODEL", "qwen/qwen3.8-27b")
        )

        # ---- SMTP (Brevo) ----
        self.smtp_host = os.getenv("SMTP_HOST", "")
        self.smtp_port = int(os.getenv("SMTP_PORT", "587"))
        self.smtp_user = os.getenv("SMTP_USER", "")
        self.smtp_password = os.getenv("SMTP_PASSWORD", "")
        self.smtp_from_email = os.getenv("SMTP_FROM_EMAIL", "")
        self.smtp_use_tls = os.getenv("SMTP_USE_TLS", "true").lower() == "true"

        # ---- RAG / Vector store ----
        self.vector_store_path = os.getenv("VECTOR_STORE_PATH", "./data/chroma_db")
        # Keep the current model as the default to match vectors already stored in Chroma.
        self.embedding_model = os.getenv("EMBEDDING_MODEL", "intfloat/multilingual-e5-large")

        # ---- LLM (generic) ----
        self.llm_provider = os.getenv("LLM_PROVIDER", "groq")
        self.llm_temperature = float(os.getenv("LLM_TEMPERATURE", "0.7"))
        self.llm_max_tokens = int(os.getenv("LLM_MAX_TOKENS", "768"))


CONFIG = CyberAIConfig()
