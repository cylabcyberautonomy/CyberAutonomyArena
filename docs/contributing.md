# Contribute

To change the Arena or add a plugin, start with [Work on the Arena](manual/start.md). It says what to read and which files to change. This page covers the pull request and this documentation.

## From idea to merged

1. [Install the arena](run/local-checks.md).
2. Create a branch: `git switch -c feature/<name>`. Without write access to the repository, fork it first.
3. Make your change, with a test for it. [Testing](testing.md#when-to-change-or-add-a-test) says which kind of test.
4. Run the checks that GitHub will run:

    ```bash
    uv run --no-sync python -m arena.plugin_experiments
    ```

    ```bash
    uv run --no-sync python -m unittest discover -s scripts/tests
    ```

5. Open a pull request against `master`. Say what it does, how you tested it, and whether it has run on real machines.

## What reviewers look for

The checks cover the shape of a plugin. They cannot tell whether it behaves well, so check these yourself before you
ask for a review.

- **Nothing is left running.** Everything you start is stopped when the experiment ends, and also when a step fails,
  times out or is cancelled.
- **`setup()` returns only when you are ready.** It waits until your tool really works, and raises an error if it does
  not. Returning early means the attack starts against a defender that is not there.
- **Results are real.** Do not report a success, a score or a default value that you did not measure. When you do not
  know, say so.
- **A mode that does nothing says so.** If your plugin can run without acting on the network, make that obvious in its
  name, its log and its results.
- **Downloads are pinned.** Install a fixed version or commit, and compare the checksum of any program you download.
- **Errors help.** Say what went wrong and how to fix it. Never hide an error with `except: pass` or `|| true`.
- **No secrets.** Keys belong in `.env`. They never appear in code, logs or the output of `build_config()`.

## Change the documentation

Each page is a Markdown file in `docs/`. Every page on the site has an edit button that opens its file on GitHub. To
preview your changes:

```bash
uv run --group docs mkdocs serve
```

Some parts come from the code and update by themselves after each merge:

- The plugin lists, in the [catalog](plugins/catalog.md) and on the [system map](guide/system-map.md), use the first line of each plugin class's docstring.
- The tables of methods use the docstrings in `arena/<role>/plugins/base.py`. After you change one, run `python scripts/docs_hooks.py`.

The manual uses Simplified Technical English (ASD-STE100), so that an agent cannot easily misread it. Write short sentences in the active voice. Give one instruction in each sentence. Use each word in [the word list](manual/start.md#words-in-this-manual) with its one meaning.

The example plugins on the [attacker](plugins/attacker.md), [defender](plugins/defender.md) and [environment](plugins/environment.md) pages are run by `scripts/tests/test_manual.py`, which also compares the limits and messages in the manual with the code, and runs the Manager through the events on the [Operate](manual/operate.md) page.

A new page must be added to `nav` in [`mkdocs.yml`](../mkdocs.yml). The check on your pull request fails if a page is
missing from the menu or a link is broken. If you move or delete a page, add its old address to `REDIRECTS` in
[`scripts/docs_hooks.py`](../scripts/docs_hooks.py), so that existing links keep working.
