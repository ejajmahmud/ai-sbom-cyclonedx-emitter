"""Core CycloneDX 1.6 AI SBOM emitter and strict schema/graph validator."""
import hashlib
import json
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set


_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_SPDX_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-+]*$")
_UUID_URN_RE = re.compile(
    r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
_ALLOWED_TRANSPORTS = frozenset({"stdio", "sse", "streamable-http"})


class AiSbomError(ValueError):
    """Raised when an AI SBOM component or manifest fails validation."""


def _validate_sha256(digest: str, label: str) -> str:
    norm = str(digest).strip().lower()
    if not _SHA256_RE.match(norm):
        raise AiSbomError(f"{label} must be a 64-character lowercase hex SHA-256 digest")
    return norm


def _validate_spdx(license_id: str, label: str) -> str:
    clean = str(license_id).strip()
    if not clean or not _SPDX_RE.match(clean):
        raise AiSbomError(f"{label} has invalid SPDX license identifier: {license_id!r}")
    return clean


@dataclass
class ModelComponent:
    name: str
    version: str
    sha256: str
    supplier: str = "unknown"
    license_id: str = "Apache-2.0"
    architecture: str = "transformer"
    bom_ref: str = ""

    def __post_init__(self) -> None:
        if not self.name.strip() or not self.version.strip():
            raise AiSbomError("Model name and version must be non-empty")
        self.sha256 = _validate_sha256(self.sha256, f"Model {self.name}")
        self.license_id = _validate_spdx(self.license_id, f"Model {self.name}")
        if not self.bom_ref:
            self.bom_ref = f"model:{self.name.strip()}@{self.version.strip()}"

    def to_cyclonedx(self) -> Dict[str, Any]:
        return {
            "type": "machine-learning-model",
            "bom-ref": self.bom_ref,
            "name": self.name,
            "version": self.version,
            "supplier": {"name": self.supplier},
            "hashes": [{"alg": "SHA-256", "content": self.sha256}],
            "licenses": [{"license": {"id": self.license_id}}],
            "modelCard": {
                "modelParameters": {
                    "architectureFamily": self.architecture,
                }
            },
        }


@dataclass
class DatasetComponent:
    name: str
    version: str
    sha256: str
    license_id: str = "CC-BY-4.0"
    source_uri: str = ""
    split: str = "train"
    bom_ref: str = ""

    def __post_init__(self) -> None:
        if not self.name.strip() or not self.version.strip():
            raise AiSbomError("Dataset name and version must be non-empty")
        self.sha256 = _validate_sha256(self.sha256, f"Dataset {self.name}")
        self.license_id = _validate_spdx(self.license_id, f"Dataset {self.name}")
        if not self.bom_ref:
            self.bom_ref = f"dataset:{self.name.strip()}@{self.version.strip()}"

    def to_cyclonedx(self) -> Dict[str, Any]:
        props = [{"name": "ai:dataset:split", "value": self.split}]
        if self.source_uri:
            props.append({"name": "ai:dataset:source", "value": self.source_uri})
        return {
            "type": "data",
            "bom-ref": self.bom_ref,
            "name": self.name,
            "version": self.version,
            "hashes": [{"alg": "SHA-256", "content": self.sha256}],
            "licenses": [{"license": {"id": self.license_id}}],
            "data": [{"type": "dataset", "name": self.name}],
            "properties": props,
        }


@dataclass
class PromptTemplateRef:
    template_id: str
    version: str
    template_text: Optional[str] = None
    sha256: Optional[str] = None
    variables: List[str] = field(default_factory=list)
    bom_ref: str = ""

    def __post_init__(self) -> None:
        if not self.template_id.strip() or not self.version.strip():
            raise AiSbomError("Prompt template_id and version must be non-empty")
        if self.sha256 is None:
            if self.template_text is None:
                raise AiSbomError("PromptTemplateRef requires either template_text or sha256")
            self.sha256 = hashlib.sha256(self.template_text.encode("utf-8")).hexdigest()
        else:
            self.sha256 = _validate_sha256(self.sha256, f"Prompt {self.template_id}")
        if not self.bom_ref:
            self.bom_ref = f"prompt:{self.template_id.strip()}@{self.version.strip()}"

    def to_cyclonedx(self) -> Dict[str, Any]:
        return {
            "type": "data",
            "bom-ref": self.bom_ref,
            "name": self.template_id,
            "version": self.version,
            "hashes": [{"alg": "SHA-256", "content": self.sha256}],
            "properties": [
                {"name": "ai:asset-type", "value": "prompt-template"},
                {"name": "ai:prompt:variables", "value": ",".join(sorted(self.variables))},
            ],
        }


@dataclass
class McpServerRef:
    name: str
    version: str
    sha256: str
    transport: str = "stdio"
    endpoint: str = ""
    bom_ref: str = ""

    def __post_init__(self) -> None:
        if not self.name.strip() or not self.version.strip():
            raise AiSbomError("MCP server name and version must be non-empty")
        if self.transport not in _ALLOWED_TRANSPORTS:
            raise AiSbomError(f"Unsupported MCP transport: {self.transport!r}")
        self.sha256 = _validate_sha256(self.sha256, f"MCP {self.name}")
        if not self.bom_ref:
            self.bom_ref = f"mcp:{self.name.strip()}@{self.version.strip()}"

    def to_cyclonedx(self) -> Dict[str, Any]:
        props = [
            {"name": "ai:asset-type", "value": "mcp-server"},
            {"name": "ai:mcp:transport", "value": self.transport},
        ]
        if self.endpoint:
            props.append({"name": "ai:mcp:endpoint", "value": self.endpoint})
        return {
            "type": "application",
            "bom-ref": self.bom_ref,
            "name": self.name,
            "version": self.version,
            "hashes": [{"alg": "SHA-256", "content": self.sha256}],
            "properties": props,
        }


class CycloneDxAiEmitter:
    """Builds CycloneDX 1.6 AI SBOM manifests with dependency lineage."""

    def __init__(self, app_name: str, app_version: str = "1.0.0", supplier: str = "ai-engineering"):
        if not app_name.strip() or not app_version.strip():
            raise AiSbomError("app_name and app_version must be non-empty")
        self.app_name = app_name.strip()
        self.app_version = app_version.strip()
        self.supplier = supplier.strip()
        self.root_ref = f"app:{self.app_name}@{self.app_version}"
        self._components: List[Dict[str, Any]] = []
        self._refs: Set[str] = {self.root_ref}
        self._edges: Dict[str, List[str]] = {self.root_ref: []}

    def _register_ref(self, ref: str) -> None:
        if ref in self._refs:
            raise AiSbomError(f"Duplicate bom-ref detected: {ref!r}")
        self._refs.add(ref)
        self._edges.setdefault(ref, [])

    def _link(self, parent_ref: str, child_ref: str) -> None:
        if parent_ref not in self._refs:
            raise AiSbomError(f"Unknown parent bom-ref: {parent_ref!r}")
        deps = self._edges.setdefault(parent_ref, [])
        if child_ref not in deps:
            deps.append(child_ref)

    def add_model(self, model: ModelComponent) -> str:
        self._register_ref(model.bom_ref)
        self._components.append(model.to_cyclonedx())
        self._link(self.root_ref, model.bom_ref)
        return model.bom_ref

    def add_dataset(self, dataset: DatasetComponent, model_ref: Optional[str] = None) -> str:
        self._register_ref(dataset.bom_ref)
        self._components.append(dataset.to_cyclonedx())
        self._link(model_ref or self.root_ref, dataset.bom_ref)
        return dataset.bom_ref

    def add_prompt(self, prompt: PromptTemplateRef) -> str:
        self._register_ref(prompt.bom_ref)
        self._components.append(prompt.to_cyclonedx())
        self._link(self.root_ref, prompt.bom_ref)
        return prompt.bom_ref

    def add_mcp_server(self, server: McpServerRef) -> str:
        self._register_ref(server.bom_ref)
        self._components.append(server.to_cyclonedx())
        self._link(self.root_ref, server.bom_ref)
        return server.bom_ref

    def emit(self, serial_number: Optional[str] = None, timestamp: Optional[str] = None) -> Dict[str, Any]:
        sn = serial_number or f"urn:uuid:{uuid.uuid4()}"
        ts = timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        dependencies = [
            {"ref": ref, "dependsOn": sorted(children)}
            for ref, children in sorted(self._edges.items())
        ]
        bom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "serialNumber": sn,
            "version": 1,
            "metadata": {
                "timestamp": ts,
                "tools": {
                    "components": [
                        {"type": "application", "name": "ai-sbom-cyclonedx-emitter", "version": "0.1.0"}
                    ]
                },
                "component": {
                    "type": "application",
                    "bom-ref": self.root_ref,
                    "name": self.app_name,
                    "version": self.app_version,
                    "supplier": {"name": self.supplier},
                },
            },
            "components": list(self._components),
            "dependencies": dependencies,
        }
        validate_cyclonedx_ai_bom(bom, strict=True)
        return bom

    def emit_json(self, indent: int = 2) -> str:
        return json.dumps(self.emit(), indent=indent)


def validate_cyclonedx_ai_bom(bom: Dict[str, Any], strict: bool = False) -> List[str]:
    """Validate CycloneDX 1.6 AI SBOM structure, hashes, licenses, and dependency graph."""
    errors: List[str] = []
    if not isinstance(bom, dict):
        errors.append("BOM root must be a JSON object")
        if strict:
            raise AiSbomError("; ".join(errors))
        return errors

    if bom.get("bomFormat") != "CycloneDX":
        errors.append("bomFormat must equal 'CycloneDX'")
    if bom.get("specVersion") != "1.6":
        errors.append("specVersion must equal '1.6'")
    sn = str(bom.get("serialNumber", ""))
    if not _UUID_URN_RE.match(sn):
        errors.append(f"serialNumber must match urn:uuid:<uuid>, got {sn!r}")
    if not isinstance(bom.get("version"), int) or bom["version"] < 1:
        errors.append("version must be a positive integer")

    known_refs: Set[str] = set()
    meta_comp = (bom.get("metadata") or {}).get("component") or {}
    root_ref = meta_comp.get("bom-ref")
    if isinstance(root_ref, str) and root_ref:
        known_refs.add(root_ref)
    else:
        errors.append("metadata.component.bom-ref is required")

    components = bom.get("components")
    if not isinstance(components, list):
        errors.append("components must be a list")
        components = []

    for idx, comp in enumerate(components):
        if not isinstance(comp, dict):
            errors.append(f"components[{idx}] must be an object")
            continue
        ref = comp.get("bom-ref")
        if not isinstance(ref, str) or not ref:
            errors.append(f"components[{idx}] missing bom-ref")
        elif ref in known_refs:
            errors.append(f"Duplicate bom-ref: {ref!r}")
        else:
            known_refs.add(ref)

        for h in comp.get("hashes", []):
            if h.get("alg") == "SHA-256" and not _SHA256_RE.match(str(h.get("content", ""))):
                errors.append(f"Component {ref!r} has invalid SHA-256 hash")
        for lic in comp.get("licenses", []):
            lid = ((lic or {}).get("license") or {}).get("id", "")
            if lid and not _SPDX_RE.match(str(lid)):
                errors.append(f"Component {ref!r} has invalid SPDX license id {lid!r}")

    deps = bom.get("dependencies")
    if not isinstance(deps, list):
        errors.append("dependencies must be a list")
    else:
        for entry in deps:
            ref = entry.get("ref")
            if ref not in known_refs:
                errors.append(f"Dependency ref {ref!r} not found in components")
            for target in entry.get("dependsOn", []):
                if target not in known_refs:
                    errors.append(f"Dependency target {target!r} not found in components")

    if strict and errors:
        raise AiSbomError("; ".join(errors))
    return errors
