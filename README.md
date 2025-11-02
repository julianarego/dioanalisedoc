# Azure Document Fraud Detection

Automated document analysis using **Azure AI Document Intelligence** and **Azure Functions**  
to detect fraud patterns, validate authenticity, and increase document security.

## Overview
This project analyzes documents (PDF, JPG, PNG) to:
- Extract fields and metadata
- Validate structural and semantic consistency
- Detect anomalies or suspicious patterns
- Return a JSON risk score

## Architecture
1. **Azure Blob Storage** – stores uploaded documents  
2. **Event Grid** – triggers analysis when new files arrive  
3. **Azure Function** – runs extraction + fraud detection rules  
4. **Azure AI Document Intelligence** – extracts text and key-value pairs  
5. **Optional:** Azure OpenAI for semantic validation  

##  Project Structure

## ⚙️ Setup
```bash
# Create virtual environment
python -m venv .venv
source .venv/bin/activate  # (Linux/macOS)
.venv\Scripts\activate     # (Windows)

# Install dependencies
pip install -r requirements.txt
func start
func azure functionapp publish <your-function-app-name>

---

### 🧾 requirements.txt
```text
azure-functions
azure-ai-formrecognizer
azure-storage-blob
requests
{
  "version": "2.0",
  "extensionBundle": {
    "id": "Microsoft.Azure.Functions.ExtensionBundle",
    "version": "[3.*, 4.0.0)"
  }
}
{
  "IsEncrypted": false,
  "Values": {
    "AzureWebJobsStorage": "UseDevelopmentStorage=true",
    "FUNCTIONS_WORKER_RUNTIME": "python",
    "FORM_RECOGNIZER_ENDPOINT": "<your-endpoint>",
    "FORM_RECOGNIZER_KEY": "<your-key>"
  }
}
class DocumentResult:
    def __init__(self, fields, content, meta):
        self.fields = fields
        self.content = content
        self.meta = meta

class FraudResult:
    def __init__(self, score, flags, status):
        self.score = score
        self.flags = flags
        self.status = status
import os
from azure.ai.formrecognizer import DocumentAnalysisClient
from azure.core.credentials import AzureKeyCredential

def analyze_document_from_blob(blob_url: str) -> dict:
    endpoint = os.getenv("FORM_RECOGNIZER_ENDPOINT")
    key = os.getenv("FORM_RECOGNIZER_KEY")
    client = DocumentAnalysisClient(endpoint, AzureKeyCredential(key))

    poller = client.begin_analyze_document_from_url("prebuilt-document", blob_url)
    result = poller.result()

    data = {
        "fields": {},
        "content": result.content,
        "meta": {"pages": len(result.pages)}
    }

    for kv in result.key_value_pairs:
        if kv.key and kv.value:
            data["fields"][kv.key.content] = kv.value.content

    return data
def run_rules(doc: dict) -> dict:
    score = 0
    flags = []

    if not doc["fields"]:
        score += 0.5
        flags.append("no_fields_extracted")

    if len(doc["content"]) < 100:
        score += 0.3
        flags.append("too_short_content")

    status = "approved"
    if score >= 0.7:
        status = "suspect"
    if score >= 1.0:
        status = "rejected"

    return {"score": score, "flags": flags, "status": status}
from azure.storage.blob import BlobServiceClient
import os, json

def get_blob_url(container: str, blob_name: str) -> str:
    account_url = os.getenv("AzureWebJobsStorage")
    blob_service = BlobServiceClient.from_connection_string(account_url)
    blob_client = blob_service.get_blob_client(container=container, blob=blob_name)
    return blob_client.url

def save_result(container: str, blob_name: str, data: dict):
    account_url = os.getenv("AzureWebJobsStorage")
    blob_service = BlobServiceClient.from_connection_string(account_url)
    blob_client = blob_service.get_blob_client(container=container, blob=f"results/{blob_name}.json")
    blob_client.upload_blob(json.dumps(data), overwrite=True)
import azure.functions as func
import json
from shared.document_intel_client import analyze_document_from_blob
from shared.rules_engine import run_rules
from shared.storage_utils import get_blob_url, save_result

def main(req: func.HttpRequest) -> func.HttpResponse:
    blob_name = req.params.get("blob_name")
    container = req.params.get("container", "input")

    if not blob_name:
        return func.HttpResponse("Missing blob_name parameter", status_code=400)

    blob_url = get_blob_url(container, blob_name)
    doc_data = analyze_document_from_blob(blob_url)
    fraud_check = run_rules(doc_data)

    result = {"blob": blob_name, "fraud_check": fraud_check}
    save_result("output", blob_name, result)

    return func.HttpResponse(json.dumps(result), mimetype="application/json")
{
  "bindings": [
    {
      "authLevel": "function",
      "type": "httpTrigger",
      "direction": "in",
      "name": "req",
      "methods": ["get", "post"]
    },
    {
      "type": "http",
      "direction": "out",
      "name": "$return"
    }
  ]
}
