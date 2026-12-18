"""Backend LLM v2 — routeur d'outils + Groq + mémoire conversationnelle"""
import logging
import re
import time
import math
import base64
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import List, Optional
from dataclasses import dataclass
import httpx
from models.knowledge_base import KnowledgeBase

from config import CONFIG
from tools.router import CommandRouter

logger = logging.getLogger("cyberai.llm")


@dataclass
class LLMConfig:
    provider: str = CONFIG.llm_provider
    model: str = CONFIG.groq_model
    temperature: float = CONFIG.llm_temperature
    max_tokens: int = CONFIG.llm_max_tokens
    api_key: Optional[str] = CONFIG.groq_api_key


SYSTEM_PROMPT_V2 = """Tu es CyberAI, assistant en cybers?curit?, audit et tests d'intrusion autoris?s.
R?ponds dans la langue de l'utilisateur. Pour une question g?n?rale, r?ponds simplement sans la d?tourner vers la cybers?curit?.
Pour une question technique, donne une r?ponse pr?cise et concise; utilise Contexte, M?thode, Commandes, R?sultats et Rem?diation seulement si cela aide.
N'invente jamais une CVE, une r?f?rence, une version, une URL, un param?tre ou un payload. Pour une cible fournie, identifie d'abord sa technologie r?elle. Si un d?tail est incertain, indique-le bri?vement et donne une m?thode de validation.
Pour un score CVSS, donne le vecteur complet et pr?cise s'il est estim?. Pour une action ? fort impact, indique le risque et le besoin d'un lab isol?.
Privil?gie les outils existants et termine par une ?tape utile. Ne r?v?le jamais ton raisonnement interne."""


class FreeLLM:
    def __init__(self, config: LLMConfig = None):
        self.config = config or LLMConfig()
        self.client = httpx.Client(timeout=120.0)
        self.router = CommandRouter()
        self.kb = KnowledgeBase()
        self.historique: list = []  # mémoire conversationnelle (8 derniers messages)
        logger.info(f"LLM prêt: {self.config.provider}/{self.config.model} | routeur d'outils actif")

    # ---------- API publique ----------
    def generate(self, prompt: str, context: str = "", risk_level: str = "low",
                 historique: Optional[List[dict]] = None) -> str:
        # 1. Routeur local (snippets vérifiés, générateurs, outils réels)
        try:
            resultat_local = self.router.route(prompt)
            if resultat_local:
                if historique is None:
                    self._memoriser(prompt, resultat_local)
                return resultat_local
        except Exception as e:
            logger.warning(f"Routeur en erreur, bascule sur le LLM : {e}")

        # 2. Connaissances pertinentes (sélectionnées par mots-clés)
        connaissances = ""
        try:
            connaissances = self.kb.selectionner(prompt, max_chars=2500)
            if connaissances:
                logger.info(f"📚 {len(connaissances)} caractères de connaissances injectés")
        except Exception as e:
            logger.warning(f"Erreur d'accès aux connaissances : {e}")

        # 3. Appel Groq avec la mémoire DE LA CONVERSATION passée en paramètre
        reponse = self._groq_chat(SYSTEM_PROMPT_V2, prompt, context, connaissances, historique)

        if reponse.startswith("RATE_LIMIT:"):
            return reponse.removeprefix("RATE_LIMIT:").strip()

        # 3b. LLM indisponible → fallback sur le contenu local (jamais d'erreur brute)
        if reponse.startswith("⚠️"):
            mots_secu = ["nmap", "sqlmap", "exploit", "cve", "payload", "vulnerab", "pentest", "hack"]
            if any(m in prompt.lower() for m in mots_secu):
                fallback = self.router.route(
                    "sql injection ddos reverse shell nmap sqlmap expliquer etapes payloads")
                if fallback:
                    return ("⚠️ Moteur IA momentanément indisponible — voici le contenu local correspondant :\n\n"
                    + fallback)
            return "⚠️ The service is temporarily unavailable. Please try again in a few seconds."

        # 4. Mémorisation globale uniquement si pas d'historique fourni
        if historique is None:
            self._memoriser(prompt, reponse)
        return reponse

    def generate_with_image(self, prompt: str, image_data: bytes, image_mime: str,
                            historique: Optional[List[dict]] = None) -> str:
        """Send a user's question and image together to the configured Groq vision model."""
        if not self.config.api_key:
            return "⚠️ Groq API key is missing."

        knowledge = ""
        try:
            knowledge = self.kb.selectionner(prompt, max_chars=2000)
        except Exception as exc:
            logger.warning("Could not load image-chat knowledge: %s", exc)

        messages = [{"role": "system", "content": SYSTEM_PROMPT_V2}]
        if knowledge:
            messages.append({"role": "system", "content": "Relevant reference material:\n" + knowledge})
        history = list(historique if historique is not None else self.historique)
        if history and history[-1].get("role") == "user" and history[-1].get("content") == prompt:
            history.pop()
        messages.extend(history[-2:])
        image_url = f"data:{image_mime};base64,{base64.b64encode(image_data).decode('ascii')}"
        messages.append({
            "role": "user",
            "content": [
                {"type": "text", "text": prompt},
                {"type": "image_url", "image_url": {"url": image_url}},
            ],
        })

        try:
            response = self.client.post(
                "https://api.groq.com/openai/v1/chat/completions",
                headers={"Authorization": f"Bearer {self.config.api_key}",
                         "Content-Type": "application/json"},
                json={"model": self.config.model, "messages": messages,
                      "temperature": self.config.temperature,
                      "max_tokens": self.config.max_tokens},
            )
            if response.status_code == 429:
                wait = self._groq_retry_after(response)
                if wait is None:
                    return "Groq is rate limiting requests. Wait a minute, then try again."
                return f"Groq is rate limiting requests. Try again in about {wait} seconds."
            response.raise_for_status()
            answer = response.json()["choices"][0]["message"]["content"]
            answer = self._stripper_raisonnement(answer)
            if historique is None:
                self._memoriser(prompt, answer)
            return answer
        except Exception as exc:
            logger.error("Groq vision request failed: %s", exc)
            return "Image analysis failed. Check the Groq model, API key, and image format."

    def reset_memoire(self) -> None:
        self.historique.clear()

    # ---------- Mémoire ----------
    def _memoriser(self, question: str, reponse: str, max_messages: int = 8) -> None:
        self.historique.append({"role": "user", "content": question[:1000]})
        self.historique.append({"role": "assistant", "content": reponse[:2000]})
        self.historique = self.historique[-max_messages:]

    # ---------- Nettoyage du raisonnement (qwen thinking) ----------
    # ---------- Nettoyage du raisonnement (qwen thinking) ----------
    @staticmethod
    def _stripper_raisonnement(texte: str) -> str:
        """Retire tout bloc qui aurait fui dans le contenu."""
        texte = texte.strip()
        balise_ouvre = "<" + "think" + ">"
        balise_ferme = "</" + "think" + ">"
        if balise_ferme in texte:
            # Ne garder que ce qui suit la fin du raisonnement
            return texte.split(balise_ferme, 1)[1].strip()
        if balise_ouvre in texte:
            # Balise ouverte sans fermeture : tout ce qui suit est le raisonnement
            return texte.split(balise_ouvre, 1)[1].strip()
        return texte

    # ---------- Groq ----------
    def _groq_chat(self, system: str, user: str, contexte: str = "",
                   connaissances: str = "", historique: Optional[List[dict]] = None) -> str:
        if not self.config.api_key:
            return "❌ Clé Groq manquante. Va sur console.groq.com"

        messages = [{"role": "system", "content": system}]

        if connaissances:
            messages.append({
                "role": "system",
                "content": (
                    "Voici des connaissances spécialisées VÉRIFIÉES (CVE récentes, méthodologies). "
                    "Utilise-les comme source de vérité quand elles correspondent au sujet posé. "
                    "Ne les contredis jamais. Si elles ne couvrent pas la question, dis-le honnêtement "
                    "plutôt que d'inventer.\n\n"
                    + connaissances
                ),
            })

        if contexte:
            messages.append({
                "role": "system",
                "content": f"Connaissances disponibles:\n{contexte[:3000]}"
            })

        # Mémoire : celle de la conversation (si fournie), sinon la mémoire globale
        hist = historique if historique is not None else self.historique
        # The API stores the current user message before calling generate().
        # Do not send it twice (once in history and once as the new prompt).
        if hist and hist[-1].get("role") == "user" and hist[-1].get("content") == user:
            hist = hist[:-1]
        messages.extend(hist[-2:])
        messages.append({"role": "user", "content": user})

        for tentative in range(3):
            try:
                r = self.client.post(
                    "https://api.groq.com/openai/v1/chat/completions",
                    headers={
                        "Authorization": f"Bearer {self.config.api_key}",
                        "Content-Type": "application/json",
                    },
                    json={
                        "model": self.config.model,
                        "messages": messages,
                        "temperature": self.config.temperature,
                        "max_tokens": self.config.max_tokens,
                        "reasoning_format": "hidden",  # qwen thinking : ne PAS renvoyer le raisonnement
                    },
                )
                if r.status_code == 429:
                    attente = self._groq_retry_after(r)
                    if attente is None:
                        message = "Groq is rate limiting requests. Wait a minute, then try again."
                    elif attente < 60:
                        message = f"Groq is rate limiting requests. Try again in about {attente} seconds."
                    elif attente < 3600:
                        minutes = max(1, math.ceil(attente / 60))
                        message = f"Groq is rate limiting requests. Try again in about {minutes} minutes."
                    else:
                        hours = max(1, math.ceil(attente / 3600))
                        message = f"Groq's quota is exhausted for now. Try again in about {hours} hours."
                    logger.warning("Groq returned 429; %s", message)
                    return "RATE_LIMIT: " + message
                r.raise_for_status()
                contenu = r.json()["choices"][0]["message"]["content"]
                return self._stripper_raisonnement(contenu)
            except Exception as e:
                logger.error(f"Erreur Groq: {e}")
                if tentative == 2:
                    return f"⚠️ Erreur: {str(e)}"
                time.sleep(1)
        return "⚠️ Limite de débit atteinte, réessaie dans quelques secondes."

    @staticmethod
    def _groq_retry_after(response) -> Optional[int]:
        """Read Groq's retry/reset headers without issuing rapid retry requests."""
        def seconds(value: Optional[str]) -> Optional[int]:
            if not value:
                return None
            try:
                return max(0, math.ceil(float(value)))
            except (TypeError, ValueError):
                pass
            try:
                parsed = parsedate_to_datetime(value)
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                return max(0, math.ceil((parsed - datetime.now(timezone.utc)).total_seconds()))
            except (TypeError, ValueError, OverflowError):
                pass
            parts = re.findall(r"(\d+(?:\.\d+)?)\s*(h|m|s|ms)", value.lower())
            if not parts:
                return None
            factors = {"h": 3600, "m": 60, "s": 1, "ms": 0.001}
            return max(0, math.ceil(sum(float(n) * factors[unit] for n, unit in parts)))

        retry_after = seconds(response.headers.get("retry-after"))
        if retry_after is not None:
            return retry_after

        resets = []
        if response.headers.get("x-ratelimit-remaining-tokens") == "0":
            value = seconds(response.headers.get("x-ratelimit-reset-tokens"))
            if value is not None:
                resets.append(value)
        if response.headers.get("x-ratelimit-remaining-requests") == "0":
            value = seconds(response.headers.get("x-ratelimit-reset-requests"))
            if value is not None:
                resets.append(value)
        return max(resets) if resets else None


llm = FreeLLM()
