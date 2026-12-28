"""Remind people to merge pull requests that are approved but still open.

Comments on each one, mentioning its author, or its approvers when the author cannot merge. Drafts are skipped.
Without --post it only prints the comments. Standard library only; needs gh.
"""
import argparse
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone

WAIT = timedelta(days=1)            # from the approval to the first reminder
REPEAT = timedelta(days=3)          # between reminders
SLACK = timedelta(hours=1)          # scheduled runs do not start at exactly the same time each day
MARKER = "<!-- merge-reminder -->"
QUERY = """
query($owner: String!, $name: String!, $endCursor: String) {
  repository(owner: $owner, name: $name) {
    pullRequests(states: OPEN, first: 25, after: $endCursor) {
      pageInfo { hasNextPage endCursor }
      nodes {
        number isDraft reviewDecision mergeable headRefOid
        author { login __typename }
        latestOpinionatedReviews(first: 20, writersOnly: true) {
          nodes { state submittedAt author { login } commit { oid } }
        }
        commits(last: 1) { nodes { commit { statusCheckRollup { state } } } }
        comments(last: 100) { nodes { body createdAt author { login } } }
      }
    }
  }
}
"""


def gh(*arguments, text=None):
    result = subprocess.run(["gh", *arguments], input=text, capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(f"gh {arguments[0]} failed: {result.stderr.strip()}")
    return result.stdout


def open_pull_requests(repository):
    owner, name = repository.split("/")
    pages = json.loads(gh("api", "graphql", "--paginate", "--slurp", "-f", f"query={QUERY}",
                          "-f", f"owner={owner}", "-f", f"name={name}"))
    return [item for page in pages for item in page["data"]["repository"]["pullRequests"]["nodes"]]


def can_merge(repository, login):
    answer = json.loads(gh("api", f"repos/{repository}/collaborators/{login}/permission"))
    return answer["permission"] in ("admin", "write")       # "write" includes the maintain role


def moment(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def approvals(pull):
    return [review for review in pull["latestOpinionatedReviews"]["nodes"]
            if review["state"] == "APPROVED" and review["author"]]


def is_due(pull, now):
    if pull["isDraft"] or pull["reviewDecision"] != "APPROVED" or not approvals(pull):
        return False
    if now - max(moment(review["submittedAt"]) for review in approvals(pull)) < WAIT:
        return False
    return all(now - moment(comment["createdAt"]) >= REPEAT - SLACK for comment in pull["comments"]["nodes"]
               if MARKER in comment["body"] and (comment["author"] or {}).get("login") == "github-actions")


def reminder(pull, author_can_merge):
    approvers = sorted({review["author"]["login"] for review in approvals(pull)})
    author = pull["author"]["login"] if pull["author"] and pull["author"]["__typename"] == "User" else None
    first = []
    if pull["mergeable"] == "CONFLICTING":
        first.append("It has conflicts with the base branch to resolve first.")
    checks = pull["commits"]["nodes"][0]["commit"]["statusCheckRollup"]
    if checks and checks["state"] in ("FAILURE", "ERROR"):
        first.append("Its checks are failing.")
    if all((review["commit"] or {}).get("oid") != pull["headRefOid"] for review in approvals(pull)):
        first.append("It has new commits since it was approved, so check that they do not need another review.")
    mentions = lambda names: " ".join(f"@{name}" for name in names)
    if author and author_can_merge:
        text = f"{mentions([author])} this pull request is approved. Please merge it when it is ready."
    else:
        text = f"{mentions(approvers)} you approved this pull request"
        text += ", and its author cannot merge it. Please merge it when it is ready."
        if author and first:
            text += f" {mentions([author])}, please see below."
    return "\n\n".join([MARKER, text, *first,
                        f"<sub>Automatic reminder, every {REPEAT.days} days while this is approved and open. "
                        "Convert it to a draft to stop them.</sub>"])


def main(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repository", default=os.environ.get("GITHUB_REPOSITORY"), help="owner/name")
    parser.add_argument("--post", action="store_true", help="post the comments instead of printing them")
    options = parser.parse_args(arguments)
    if not options.repository:
        parser.error("--repository is required outside GitHub Actions")
    now = datetime.now(timezone.utc)
    for pull in open_pull_requests(options.repository):
        if not is_due(pull, now):
            continue
        author = pull["author"]
        allowed = bool(author) and author["__typename"] == "User" and can_merge(options.repository, author["login"])
        body = reminder(pull, allowed)
        print(f"#{pull['number']}\n{body}\n")
        if options.post:
            gh("pr", "comment", str(pull["number"]), "--repo", options.repository, "--body-file", "-", text=body)
    return 0


if __name__ == "__main__":
    sys.exit(main())
