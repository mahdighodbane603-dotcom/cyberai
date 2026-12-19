"""Image processing helpers."""
import io, base64, logging
from dataclasses import dataclass
from PIL import Image
import httpx

logger = logging.getLogger("cyberai.multimodal")

@dataclass
class MMConfig:
    vision_provider: str = "llava"
    ollama_base: str = "http://localhost:11434"

class MultimodalProcessor:
    def __init__(self, config: MMConfig = None):
        self.config = config or MMConfig()
        self.http = httpx.Client(timeout=120)
        logger.info("Multimodal prêt")
    
    def encode_image(self, img_data: bytes, max_size=2048):
        img = Image.open(io.BytesIO(img_data))
        if max(img.size) > max_size:
            r = max_size / max(img.size)
            img = img.resize((int(img.size[0]*r), int(img.size[1]*r)), Image.LANCZOS)
        buf = io.BytesIO()
        img.save(buf, format=img.format or "PNG")
        return base64.b64encode(buf.getvalue()).decode(), (img.format or "png").lower()
    
    def analyze_image(self, img_data: bytes, prompt="Décris cette image"):
        b64, _ = self.encode_image(img_data)
        try:
            r = self.http.post(f"{self.config.ollama_base}/api/generate",
                json={"model":"llava:13b","prompt":prompt,"images":[b64],"stream":False}, timeout=120)
            return r.json()["response"]
        except Exception as e:
            return f"⚠️ Erreur: {e}"
    
    def extract_text_ocr(self, img_data: bytes) -> str:
        try:
            import pytesseract
            return pytesseract.image_to_string(Image.open(io.BytesIO(img_data)), lang="fra+eng").strip()
        except Exception as e:
            return f"⚠️ OCR: {e}"
    
multimodal = MultimodalProcessor()
