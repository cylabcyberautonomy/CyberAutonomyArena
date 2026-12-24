"""Refuse a plugin class that would skip a lifecycle step. Runs when the class is defined, before any experiment."""
import inspect


def _overrides(cls, base, name):
    return inspect.getattr_static(cls, name) is not inspect.getattr_static(base, name)


def _signature_problem(cls, base, name):
    """How an override's arguments differ from the base's, where a value would land in the wrong parameter."""
    original, override = getattr(base, name), getattr(cls, name)
    if inspect.iscoroutinefunction(original) != inspect.iscoroutinefunction(override):
        return f"{name}() must be {'async' if inspect.iscoroutinefunction(original) else 'sync'}"
    wanted = list(inspect.signature(original).parameters)
    actual = list(inspect.signature(override).parameters.values())
    flexible = {inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD}
    if any(item.kind in flexible for item in actual):
        return None
    extra = [item.name for item in actual[len(wanted):] if item.default is item.empty]
    if [item.name for item in actual[:len(wanted)]] != wanted or extra:
        return f"{name}() must take ({', '.join(wanted)}), and any extra argument needs a default"
    return None


def enforce_contract(cls, base, *, required, framework):
    """Raise TypeError unless cls implements every required hook and leaves the framework's own methods alone.

    A tuple in `required` means at least one of those hooks. A hook with nothing to do must still be written out,
    so that skipping a step is a decision in the plugin and never an oversight."""
    problems = []
    for hook in required:
        names = hook if isinstance(hook, tuple) else (hook,)
        if not any(_overrides(cls, base, name) for name in names):
            problems.append(f"must implement {' or '.join(name + '()' for name in names)}")
    for name in sorted(framework):
        if _overrides(cls, base, name):
            problems.append(f"must not override {name}(), which the arena drives")
    for name, member in vars(base).items():
        if (not name.startswith("_") and name not in framework and _overrides(cls, base, name)
                and inspect.isroutine(getattr(base, name))):
            problem = _signature_problem(cls, base, name)
            if problem:
                problems.append(problem)
    if problems:
        raise TypeError(f"{cls.__name__}: " + "; ".join(problems))
