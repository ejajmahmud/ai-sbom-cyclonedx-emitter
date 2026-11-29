"""CLI for AI SBOM CycloneDX Emitter."""
import argparse
import json
from typing import List, Optional
from .core import (
    CycloneDxAiEmitter,
    DatasetComponent,
    McpServerRef,
    ModelComponent,
    PromptTemplateRef,
    validate_cyclonedx_ai_bom,
)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Emit or validate CycloneDX 1.6 AI SBOM JSON")
    parser.add_argument("--app-name", default="demo-ai-agent", help="Application name")
    parser.add_argument("--app-version", default="1.0.0", help="Application version")
    parser.add_argument("--model-name", default="llama-3-8b", help="Base model name")
    parser.add_argument("--model-sha256", default="a" * 64, help="Base model SHA-256 hex")
    parser.add_argument("--validate", help="Path to existing CycloneDX JSON file to validate")
    parser.add_argument("--demo", action="store_true", help="Emit a complete demo AI SBOM")
    args = parser.parse_args(argv)

    if args.validate:
        with open(args.validate, "r", encoding="utf-8") as fh:
            bom = json.load(fh)
        errs = validate_cyclonedx_ai_bom(bom, strict=False)
        print(json.dumps({"valid": len(errs) == 0, "errors": errs}, indent=2))
        return 0 if not errs else 1

    emitter = CycloneDxAiEmitter(app_name=args.app_name, app_version=args.app_version)
    m_ref = emitter.add_model(ModelComponent(name=args.model_name, version="1.0.0", sha256=args.model_sha256))
    if args.demo:
        emitter.add_dataset(DatasetComponent(name="eval-corpus", version="2026.1", sha256="b" * 64), model_ref=m_ref)
        emitter.add_prompt(PromptTemplateRef(template_id="system-guard", version="1.2", template_text="Answer {{question}}.", variables=["question"]))
        emitter.add_mcp_server(McpServerRef(name="repo-search", version="0.4.0", sha256="c" * 64, transport="stdio"))
    print(emitter.emit_json())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
