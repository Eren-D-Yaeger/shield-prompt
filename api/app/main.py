from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from .scanner import scan_prompt

app = FastAPI(title="ShieldPrompt Firewall API", version="1.0.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


class ScanRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=20000)
    firewall_enabled: bool = True


@app.get("/healthz")
def healthz():
    return {"status": "ok", "service": "shield-prompt-api"}


@app.post("/api/v1/scan")
def scan(req: ScanRequest):
    return scan_prompt(req.text, req.firewall_enabled)
