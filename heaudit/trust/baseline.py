import sys
if sys.platform == "win32":
    try: sys.stdout.reconfigure(encoding="utf-8")
    except: pass

from datetime import date


class BaselineMonitor:
    """行为基线异常检测 — 记录每次扫描指标，偏离超阈值时告警"""

    def __init__(self, threshold_multiplier: float = 15.0):
        self.history: list[dict] = []
        self.threshold_multiplier = threshold_multiplier

    def record(self, scan_result: dict):
        self.history.append({
            "date": date.today().isoformat(),
            "total_rules": scan_result.get("total_rules", 0),
            "passed": scan_result.get("passed", 0),
            "failed": scan_result.get("failed", 0),
            "hard_blocks": scan_result.get("hard_blocks", 0),
            "duration_ms": scan_result.get("duration_ms", 0),
        })

    def baseline(self) -> dict:
        if len(self.history) < 3:
            return {"established": False, "message": "至少需要3次扫描记录建立基线"}
        values = [(h["total_rules"], h["passed"], h["failed"], h["hard_blocks"])
                  for h in self.history[-10:]]
        avg_rules = sum(v[0] for v in values) / len(values)
        avg_failed = sum(v[2] for v in values) / len(values)
        return {
            "established": True,
            "samples": len(values),
            "avg_total_rules": avg_rules,
            "avg_failed": avg_failed,
            "threshold_failed": max(3, avg_failed * self.threshold_multiplier),
        }

    def is_anomaly(self, scan_result: dict) -> tuple:
        bl = self.baseline()
        if not bl["established"]:
            return False, "基线未建立"
        failed = scan_result.get("failed", 0)
        if failed > bl["threshold_failed"]:
            return True, f"失败数{failed}超过基线阈值{bl['threshold_failed']:.0f}（{self.threshold_multiplier}x基线）"
        return False, "正常"
