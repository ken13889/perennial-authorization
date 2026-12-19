"""Prove a revoked grant blocks dispatch even after the SDK persisted allow."""

import asyncio
import json

from perennial_review_demo import run_demo

if __name__ == "__main__":
    print(json.dumps(asyncio.run(run_demo(revoke_after_resolution=True)), indent=2))
