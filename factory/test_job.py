"""Tests for factory/bin/job. Run: python3 factory/test_job.py"""

import json
import os
import tempfile
import unittest
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path
from unittest import mock

loader = SourceFileLoader("job", str(Path(__file__).parent / "bin" / "job"))
job = module_from_spec(spec_from_loader("job", loader))
loader.exec_module(job)

MODEL = next(iter(job.CONFIG["prices_usd_per_mtok"]))
PRICE = job.CONFIG["prices_usd_per_mtok"][MODEL]["output"]


def prompt(job_id):
    return {"type": "user", "message": {"content": f"Job folder: {job.job_dir(job_id)}/."}}


def answer(message_id):
    return {"type": "assistant", "message": {
        "id": message_id, "model": MODEL, "usage": {"output_tokens": 1_000_000}}}


class CostTest(unittest.TestCase):
    def test_finds_the_prompt_on_any_line(self):
        attachment = {"type": "attachment", "attachment": {}}
        transcripts = {
            "prompt-first": [prompt("001-a"), answer("m1")],
            "attachments-first": [attachment, attachment, prompt("001-a"), answer("m2")],
            "other-job": [attachment, prompt("002-b"), answer("m3")],
            "no-prompt": [attachment],
            "empty": [],
        }
        with tempfile.TemporaryDirectory() as config, \
                mock.patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": config}):
            folder = job.transcripts_dir() / "session" / "subagents"
            folder.mkdir(parents=True)
            for name, lines in transcripts.items():
                (folder / f"agent-{name}.jsonl").write_text(
                    "".join(json.dumps(line) + "\n" for line in lines))
            self.assertEqual(job.cost_usd({"id": "001-a"}), round(2 * PRICE, 2))


if __name__ == "__main__":
    unittest.main()
