"""v3 extension seam for ephemeral Docker canary sandbox verification."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from .models import BundleInventory, Finding

if TYPE_CHECKING:
    from .intake import StagedBundle


@dataclass
class SandboxRunResult:
    """Additive runtime telemetry and findings from a dynamic canary run."""

    findings: list[Finding] = field(default_factory=list)
    observations: list[str] = field(default_factory=list)


class DynamicSandboxRunner(ABC):
    """Abstract interface allowing v3 --sandbox docker runners to plug in."""

    @abstractmethod
    def run(
        self,
        staged_bundle: StagedBundle,
        inventory: BundleInventory,
    ) -> SandboxRunResult:
        """Execute eligible scripts in an isolated canary container."""


class NullSandboxRunner(DynamicSandboxRunner):
    """Default v1/v2 no-op sandbox runner (zero container dependencies)."""

    def run(
        self,
        staged_bundle: StagedBundle,
        inventory: BundleInventory,
    ) -> SandboxRunResult:
        return SandboxRunResult()
