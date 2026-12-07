#!/usr/bin/env python3
"""Send real NetFlow v9 scenario samples to a collector over UDP.

Examples:
  python scripts/send_samples.py --scenario loss_refresh
  python scripts/send_samples.py --scenario mixed --target-host 127.0.0.1 --target-port 9995
  docker compose exec netflow-collector \
      python scripts/send_samples.py --scenario loss --target-host 127.0.0.1
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import simulator  # noqa: E402


def _maybe_configure_api(api_base: str | None, plan: simulator.ScenarioPlan,
                         target_host: str, target_port: int) -> None:
    if not api_base:
        return
    sender_ip = simulator.detect_source_ip(target_host, target_port)
    body = json.dumps({
        "sender_ip": sender_ip,
        "source_id": plan.source_id,
        **plan.config,
    }).encode()
    req = urllib.request.Request(
        api_base.rstrip("/") + "/api/lanes/config",
        data=body,
        headers={"Content-Type": "application/json"},
        method="PUT",
    )
    try:
        with urllib.request.urlopen(req, timeout=3) as resp:
            resp.read()
        print(f"[config] lane {sender_ip}:{plan.source_id} configured via {api_base}")
    except Exception as exc:  # noqa: BLE001
        print(f"[config] skip API configuration ({exc}); receiver uses lane defaults")


def main() -> int:
    parser = argparse.ArgumentParser(description="Send NetFlow v9 sample scenarios")
    parser.add_argument("--scenario", "-s", default="loss_refresh",
                        choices=list(simulator.SCENARIO_CHOICES))
    parser.add_argument("--target-host", default=os.getenv("NF_TARGET_HOST", "127.0.0.1"))
    parser.add_argument("--target-port", type=int, default=int(os.getenv("NF_TARGET_PORT", "9995")))
    parser.add_argument("--api-base", default=os.getenv("NF_API_BASE", "http://127.0.0.1:8000"),
                        help="Collector HTTP API used to push per-lane config; pass empty to skip")
    parser.add_argument("--source-id", type=int, default=None)
    parser.add_argument("--if-index", type=int, default=simulator.DEFAULT_IF_INDEX)
    parser.add_argument("--byte-size", type=int, default=simulator.DEFAULT_BYTE_SIZE)
    parser.add_argument("--list", action="store_true", help="list scenarios and exit")
    args = parser.parse_args()

    if args.list:
        for item in simulator.catalog():
            print(f"{item['name']:<20} {item['title']}  ({item['step_count']} packets)")
        return 0

    plan = simulator.build_scenario(
        args.scenario,
        source_id=args.source_id,
        if_index=args.if_index,
        byte_size=args.byte_size,
    )
    print(f"[plan] scenario={plan.name} source_id={plan.source_id}")
    print(f"[plan] {plan.description}")
    print(f"[plan] config={json.dumps(plan.config, ensure_ascii=False)}")

    _maybe_configure_api(args.api_base or None, plan, args.target_host, args.target_port)

    report = simulator.send_plan(plan, args.target_host, args.target_port)
    print(f"[send] {report['datagrams_sent']} NetFlow v9 datagrams -> {report['target']}")
    for step in report["steps"]:
        print(f"  #{step['index']:<2} seq={step['seq']:<4} {step['label']} ({step['bytes']}B)")
    print("[done] query results:")
    print(f"  curl -s {args.api_base or 'http://127.0.0.1:8000'}/api/lanes/"
          f"{simulator.detect_source_ip(args.target_host, args.target_port)}/{plan.source_id}")
    print(f"  curl -s {args.api_base or 'http://127.0.0.1:8000'}/api/interfaces")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
