"""匯入結果的收集。"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field


@dataclass
class Results:
    items: list[dict] = field(default_factory=list)

    def add(self, kind: str, target: str, action: str, detail: str = "", dropped: list[str] | None = None,
            reset: list[str] | None = None) -> None:
        self.items.append(
            {"kind": kind, "target": target, "action": action, "detail": detail, "dropped": dropped or [],
             "reset": reset or []}
        )

    def counts(self) -> dict[str, Counter]:
        out: dict[str, Counter] = {}
        for it in self.items:
            out.setdefault(it["kind"], Counter())[it["action"]] += 1
        return out

    def errors(self) -> list[dict]:
        return [it for it in self.items if it["action"] == "error"]
