import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from ai_sbom_cyclonedx_emitter import (
    AiSbomError,
    CycloneDxAiEmitter,
    DatasetComponent,
    McpServerRef,
    ModelComponent,
    PromptTemplateRef,
    validate_cyclonedx_ai_bom,
)
from ai_sbom_cyclonedx_emitter.cli import main as cli_main


class TestAiSbomCycloneDxEmitter(unittest.TestCase):
    def test_full_bom_emission_and_validation(self):
        emitter = CycloneDxAiEmitter(app_name="rag-agent", app_version="0.9.0")
        m_ref = emitter.add_model(ModelComponent(name="base-llm", version="1.0", sha256="0" * 64))
        d_ref = emitter.add_dataset(DatasetComponent(name="wiki-clean", version="2026.1", sha256="1" * 64), model_ref=m_ref)
        p_ref = emitter.add_prompt(PromptTemplateRef(template_id="qa", version="1.0", template_text="Q: {{q}}", variables=["q"]))
        s_ref = emitter.add_mcp_server(McpServerRef(name="docs-mcp", version="0.2", sha256="2" * 64, transport="streamable-http"))

        bom = emitter.emit()
        self.assertEqual(bom["bomFormat"], "CycloneDX")
        self.assertEqual(bom["specVersion"], "1.6")
        self.assertEqual(len(bom["components"]), 4)
        self.assertEqual(validate_cyclonedx_ai_bom(bom, strict=True), [])
        dep_map = {d["ref"]: d["dependsOn"] for d in bom["dependencies"]}
        self.assertIn(d_ref, dep_map[m_ref])
        self.assertIn(p_ref, dep_map[emitter.root_ref])
        self.assertIn(s_ref, dep_map[emitter.root_ref])

    def test_invalid_sha256_and_transport_rejected(self):
        with self.assertRaises(AiSbomError):
            ModelComponent(name="bad", version="1.0", sha256="not-a-sha256")
        with self.assertRaises(AiSbomError):
            McpServerRef(name="srv", version="1.0", sha256="a" * 64, transport="gopher")

    def test_duplicate_bom_ref_rejected(self):
        emitter = CycloneDxAiEmitter("dup-app")
        emitter.add_model(ModelComponent(name="m", version="1.0", sha256="a" * 64))
        with self.assertRaises(AiSbomError):
            emitter.add_model(ModelComponent(name="m", version="1.0", sha256="b" * 64))

    def test_validator_catches_dangling_dependency(self):
        emitter = CycloneDxAiEmitter("graph-app")
        emitter.add_model(ModelComponent(name="m1", version="1.0", sha256="a" * 64))
        bom = emitter.emit()
        bom["dependencies"].append({"ref": "missing:ref", "dependsOn": ["also:missing"]})
        errs = validate_cyclonedx_ai_bom(bom, strict=False)
        self.assertTrue(any("missing:ref" in e for e in errs))
        with self.assertRaises(AiSbomError):
            validate_cyclonedx_ai_bom(bom, strict=True)

    def test_cli_demo_and_validate_file(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["--demo"])
        self.assertEqual(rc, 0)
        bom = json.loads(buf.getvalue())
        self.assertEqual(bom["specVersion"], "1.6")

        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tmp:
            json.dump(bom, tmp)
            tmp_path = tmp.name
        try:
            vbuf = io.StringIO()
            with redirect_stdout(vbuf):
                rc2 = cli_main(["--validate", tmp_path])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(vbuf.getvalue())["valid"])
        finally:
            os.unlink(tmp_path)


if __name__ == "__main__":
    unittest.main()
