"""v2 extension seam for the hardened, toolless semantic LLM reviewer."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from .models import BundleInventory, Finding, ReviewBrief


@dataclass
class SemanticReviewResult:
    """Additive findings and risk notes returned by a semantic reviewer."""

    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


class SemanticReviewer(ABC):
    """Abstract interface allowing v2 --llm judges to plug in cleanly."""

    @abstractmethod
    def review(
        self,
        inventory: BundleInventory,
        static_findings: list[Finding],
        review_brief: ReviewBrief,
    ) -> SemanticReviewResult:
        """Inspect sanitized bundle evidence and emit additive findings only."""


class NullSemanticReviewer(SemanticReviewer):
    """Default v1 no-op semantic reviewer (harness reviews review_brief)."""

    def review(
        self,
        inventory: BundleInventory,
        static_findings: list[Finding],
        review_brief: ReviewBrief,
    ) -> SemanticReviewResult:
        return SemanticReviewResult()
