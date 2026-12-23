import importlib.util
import json
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from io import StringIO
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "remind_to_merge.py"
spec = importlib.util.spec_from_file_location("remind_to_merge", SCRIPT)
remind = importlib.util.module_from_spec(spec)
spec.loader.exec_module(remind)


def ago(**time):
    return (datetime.now(timezone.utc) - timedelta(**time)).strftime("%Y-%m-%dT%H:%M:%SZ")


def pull(**changes):
    review = {"state": "APPROVED", "submittedAt": ago(days=2), "author": {"login": "reviewer"}, "commit": {"oid": "head"}}
    return {"number": 7, "isDraft": False, "reviewDecision": "APPROVED", "mergeable": "MERGEABLE", "headRefOid": "head",
            "author": {"login": "writer", "__typename": "User"}, "latestOpinionatedReviews": {"nodes": [review]},
            "commits": {"nodes": [{"commit": {"statusCheckRollup": {"state": "SUCCESS"}}}]},
            "comments": {"nodes": []}, **changes}


class MergeReminderTest(unittest.TestCase):
    def run_script(self, pulls, permission="write", post=True):
        """The comments posted, as (pull request number, body)."""
        posted = []

        def gh(*arguments, text=None):
            if arguments[:2] == ("api", "graphql"):
                return json.dumps([{"data": {"repository": {"pullRequests": {"nodes": pulls}}}}])
            if arguments[0] == "api":
                return json.dumps({"permission": permission})
            self.assertEqual(arguments[:2], ("pr", "comment"))
            posted.append((arguments[2], text))
            return ""
        with patch.object(remind, "gh", gh), redirect_stdout(StringIO()):
            remind.main(["--repository", "owner/name", *(["--post"] if post else [])])
        return posted

    def comment(self, login="github-actions", **time):
        return {"nodes": [{"body": f"{remind.MARKER} text", "createdAt": ago(**time), "author": {"login": login}}]}

    def test_the_author_is_asked_to_merge(self):
        [(number, body)] = self.run_script([pull()])
        self.assertEqual(number, "7")
        self.assertIn("@writer this pull request is approved", body)
        self.assertNotIn("@reviewer", body)
        self.assertNotIn("conflicts", body)

    def test_the_approver_is_asked_when_the_author_cannot_merge(self):
        [(_, body)] = self.run_script([pull()], permission="read")
        self.assertIn("@reviewer you approved", body)
        self.assertNotIn("@writer", body)
        [(_, body)] = self.run_script([pull(mergeable="CONFLICTING")], permission="read")
        self.assertIn("@writer, please see below", body)
        [(_, body)] = self.run_script([pull(author={"login": "dependabot", "__typename": "Bot"})])
        self.assertNotIn("@dependabot", body)

    def test_what_blocks_the_merge_is_named(self):
        failing = {"nodes": [{"commit": {"statusCheckRollup": {"state": "FAILURE"}}}]}
        [(_, body)] = self.run_script([pull(mergeable="CONFLICTING", commits=failing, headRefOid="newer")])
        for text in ("conflicts", "checks are failing", "new commits since it was approved"):
            self.assertIn(text, body)

    def test_only_approved_and_waiting_pull_requests_are_reminded(self):
        fresh = pull()
        fresh["latestOpinionatedReviews"]["nodes"][0]["submittedAt"] = ago(hours=2)
        self.assertEqual(self.run_script([
            fresh, pull(isDraft=True), pull(reviewDecision="CHANGES_REQUESTED"), pull(reviewDecision=None)]), [])

    def test_reminders_repeat_after_three_days(self):
        self.assertEqual(self.run_script([pull(comments=self.comment(days=2))]), [])
        self.assertEqual(len(self.run_script([pull(comments=self.comment(days=3))])), 1)
        # Someone quoting a reminder does not postpone the next one.
        self.assertEqual(len(self.run_script([pull(comments=self.comment(login="writer", days=1))])), 1)

    def test_nothing_is_posted_without_the_option(self):
        self.assertEqual(self.run_script([pull()], post=False), [])


if __name__ == "__main__":
    unittest.main()
