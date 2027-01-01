"""Refuse a plugin class that would skip a lifecycle step. Runs when the class is defined, before any experiment."""
import ast
import inspect
import logging
import textwrap

logger = logging.getLogger(__name__)


def _overrides(cls, base, name):
    return inspect.getattr_static(cls, name) is not inspect.getattr_static(base, name)


def _describe(base, name):
    """The hook's arguments and purpose, for whoever has to write it."""
    method = inspect.getattr_static(base, name)
    arguments = inspect.signature(getattr(method, "__func__", method)).parameters
    purpose = " ".join((inspect.getdoc(getattr(base, name)) or "").split()).removeprefix("REQUIRED. ")
    return f"{name}({', '.join(arguments)}): {purpose}"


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


def _unknown_calls(cls):
    """Methods that the class calls on itself but that do not exist. Python only notices when it reaches the call."""
    known, called = set(dir(cls)), {}
    for owner in cls.__mro__:
        known.update(getattr(owner, "__annotations__", {}), getattr(owner, "__private_attributes__", {}))
        if owner.__module__.split(".")[0] in ("pydantic", "builtins"):
            continue
        for item in vars(owner).values():
            function = inspect.unwrap(getattr(item, "__func__", None) or getattr(item, "fget", None) or item)
            if not inspect.isfunction(function) or function.__name__ == "<lambda>":
                continue   # the source of a lambda is the whole statement around it
            try:
                tree = ast.parse(textwrap.dedent(inspect.getsource(function)))
            except (OSError, TypeError, SyntaxError):
                continue   # no source to read, for example in an interactive session
            for node in ast.walk(tree):
                if isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Store):
                    known.add(node.attr)
                elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                      and isinstance(node.func.value, ast.Name) and node.func.value.id in ("self", "cls")):
                    called.setdefault(node.func.attr, function.__name__)
    return [f"{user}() calls {name}(), which {cls.__name__} does not have. Define it there, or correct the name"
            for name, user in sorted(called.items()) if name not in known]


def contract_problem(cls, base, name, *, required, framework):
    """Why cls cannot be used, or None when it implements every required hook and leaves the framework's methods alone.

    The caller refuses only this plugin. Raising here would stop the import that loads all the others too.

    A tuple in `required` means at least one of those hooks. A hook with nothing to do must still be written out,
    so that skipping a step is a decision in the plugin and never an oversight."""
    problems, missing = [], []
    for hook in required:
        names = hook if isinstance(hook, tuple) else (hook,)
        if not any(_overrides(cls, base, option) for option in names):
            missing.append(" or ".join(_describe(base, option) for option in names))
    for hook in sorted(framework):
        if _overrides(cls, base, hook):
            problems.append(f"{cls.__name__} must not override {hook}(), which the arena drives")
    for hook in vars(base):
        if (not hook.startswith("_") and hook not in framework and _overrides(cls, base, hook)
                and inspect.isroutine(getattr(base, hook))):
            problem = _signature_problem(cls, base, hook)
            if problem:
                problems.append(problem)
    problems += _unknown_calls(cls)
    if missing:
        problems.append(f"it does not implement every required method. Add to {cls.__name__} in {cls.__module__}: "
                        + "; ".join(missing))
    if not problems:
        return None
    problem = f"{base.__name__.removesuffix('Plugin')} plugin {name!r} cannot be used: " + "; ".join(problems)
    logger.error(problem)
    return problem
