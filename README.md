# CyberAI

CyberAI is a cybersecurity-focused conversational assistant built with FastAPI. It uses Groq's hosted Qwen model for text responses, stores accounts and chat history in SQLite, and includes local knowledge, tool-routing, and image-analysis components.

> **Project status:** This is a development project, not a production-hardened security product. Audio routes are present but are currently nonfunctional. See [Known limitations](#known-limitations) before relying on any component.

## Features

- **Text chat through Groq.** The default model is `qwen/qwen3.8-27b`. Qwen runs on Groq's servers; it is not installed locally.
- **Accounts and sessions.** Registration, email verification, login, logout, and password reset. Passwords are hashed with PBKDF2-HMAC-SHA256; sessions and users are stored in SQLite.
- **Conversation history.** Conversations are associated with their owner and saved in SQLite.
- **Local Markdown knowledge.** For regular text chat, `models/knowledge_base.py` selects relevant sections from the root `knowledge/` directory by keyword and adds them to the Groq prompt.
- **Prompt routing.** `tools/router.py` can answer supported requests with local snippets or route selected requests to integrations such as Nmap, sqlmap, and SearchSploit, when those programs are installed and configured.
- **Image chat.** `/chat_with_image` sends an uploaded image and the user's question to the configured Groq model. The model must support image input.
- **Separate local image endpoint.** `/analyze_image` uses Ollama with `llava:13b` and attempts OCR with Tesseract. It is separate from the Groq image-chat flow.
- **Vector-search component.** `rag_pipeline.py` uses ChromaDB and Sentence Transformers (`intfloat/multilingual-e5-large`) with `cve`, `exploit`, and `technique` collections. It is not the retrieval path used by regular text chat; the regular chat path uses the Markdown keyword selector described above.
- **Deployment files.** A Dockerfile and Render service configuration are included.

## How a text-chat request works

1. The browser sends the message with the user's bearer session token.
2. FastAPI validates the session and checks conversation ownership.
3. The local router handles recognized requests when it has a matching response or integration.
4. Otherwise, CyberAI selects relevant Markdown sections, includes a short recent history, and calls Groq's chat-completions API.
5. The assistant reply is returned to the browser and saved in SQLite.

The prompt and conversation history are kept short, and the default response limit is 768 tokens to reduce usage. Groq still applies account rate limits; the application displays a wait message when the API returns HTTP 429.

## Requirements

- Python 3.9 or newer (the Docker image uses Python 3.11).
- A Groq API key for text chat and Groq image chat.
- SMTP credentials if email verification and password-reset emails should be delivered. Brevo is supported through standard SMTP settings.
- Optional: Ollama with the `llava:13b` model and Tesseract OCR for `/analyze_image`.
- Optional: Nmap, sqlmap, and SearchSploit installed and available on `PATH` for their respective router integrations.

## Local setup (Windows PowerShell)

From the repository directory:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Create a `.env` file in the project root and set the values you need. Never commit this file or paste real keys into issues, screenshots, or documentation.

```dotenv
GROQ_API_KEY=your_groq_api_key
GROQ_MODEL=qwen/qwen3.8-27b
LLM_TEMPERATURE=0.7
LLM_MAX_TOKENS=768

API_HOST=127.0.0.1
API_PORT=8000
LOG_LEVEL=INFO

VECTOR_STORE_PATH=./data/chroma_db
EMBEDDING_MODEL=intfloat/multilingual-e5-large

# Optional SMTP (Brevo example)
SMTP_HOST=smtp-relay.brevo.com
SMTP_PORT=587
SMTP_USER=your_smtp_login
SMTP_PASSWORD=your_smtp_key
SMTP_FROM_EMAIL=verified_sender@example.com
SMTP_USE_TLS=true

# Optional paths; defaults are shown
# CYBERAI_DB_PATH=./data/cyberai.db
# CYBERAI_EMAIL_LOG_PATH=./logs/emails.log
```

Start the server:

```powershell
python -m uvicorn main:app --host 127.0.0.1 --port 8000
```

Open the chat UI at [http://127.0.0.1:8000/demo](http://127.0.0.1:8000/demo). FastAPI's interactive API documentation is at [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs).

If port 8000 is already in use, stop the existing server or choose another port, for example `--port 8001`.

The first start may take time while the embedding model loads. If it cannot be loaded, the app can still start with vector search disabled; ordinary text chat uses the Groq API and Markdown knowledge selector.

## API endpoints

| Endpoint | Purpose |
| --- | --- |
| `GET /status` | Basic service status |
| `GET /demo` | Browser chat interface |
| `POST /auth/register` | Create an account and request email verification |
| `POST /auth/verify` | Verify an account and create a session |
| `POST /auth/resend` | Request another verification code |
| `POST /auth/login` | Start a session |
| `POST /auth/logout` | End the current session |
| `GET /auth/me` | Return the current account |
| `POST /auth/forgot-password` | Request a reset code |
| `POST /auth/reset-password` | Reset the password using a code |
| `POST /chat` | Send a text message (authenticated) |
| `POST /chat_with_image` | Send an image and question together (authenticated) |
| `/api/conversations` | Create, list, read, and delete the current user's conversations |
| `POST /analyze_image` | Separate Ollama/Tesseract image-analysis endpoint |
| `POST /speech_to_text`, `/text_to_speech`, `/chat_with_audio` | Audio endpoints; currently nonfunctional/experimental |

Protected endpoints require `Authorization: Bearer <session-token>`.

## Data and privacy

- `data/cyberai.db` stores accounts, sessions, conversations, and messages.
- `data/chroma_db/` stores the ChromaDB vector index.
- `logs/emails.log` may contain verification/reset codes when SMTP is not configured and development fallback logging is used. Treat it as sensitive.
- Chat text is sent to Groq for model inference. Image chat sends the uploaded image to Groq as image input. Do not send sensitive material unless your deployment and provider settings allow it.
- `.env`, local databases, logs, and vector data are excluded from Docker build context by `.dockerignore`; keep them out of Git as well.

## Docker

Build and run from the project root:

```powershell
docker build -t cyberai .
docker run --rm -p 8000:8000 --env-file .env `
  -v cyberai-data:/app/data `
  -v cyberai-logs:/app/logs `
  cyberai
```

The named Docker volumes preserve database and vector data between container runs. The `.env` file is supplied to the container at runtime and is excluded from the image build context.

## Render deployment

The repository includes `render.yaml`. Configure `GROQ_API_KEY` in the Render dashboard. Add SMTP settings there if account emails are required. Persistent storage is needed if SQLite accounts/conversations or the Chroma index must survive service restarts; without a persistent disk, local container files may be lost on redeploy.

## Security and authorized use

The project includes security-tool integrations, and some routes can execute local tools. Use them only against systems you own or are explicitly authorized to assess, preferably in an isolated lab. The router is not a complete safety boundary.

Before exposing the service publicly, review CORS (currently permissive), add request/rate limits, use HTTPS, protect persistent storage and logs, and verify email/IP allow-list settings with your SMTP provider. Do not treat this project as production-hardened without an independent security review.

## Known limitations

- Audio features are currently nonfunctional and should not be presented as available.
- `/analyze_image` depends on a separately running Ollama service and a downloaded vision model. `/chat_with_image` instead uses Groq and requires a vision-capable model and working Groq credentials.
- ChromaDB vector retrieval is a separate component; ordinary text chat currently uses keyword-selected Markdown sections instead.
- Groq can return rate-limit errors. Wait for the provider's indicated reset time or review the account's quota.
- SMTP delivery requires valid credentials, a verified sender, and authorization for the application's outgoing IP address.

## License

No license file is currently included. Ask the repository owner before reusing or redistributing this project.
