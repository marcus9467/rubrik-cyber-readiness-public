"""Interpret the error shapes produced by the read-only collectors."""


def failures(node, path=""):
    """Yield (path, message) for every error stub in a collected section.

    Two shapes: an {"error": ...} stub, and an "errors" list some collectors (licensing) keep beside partial data.
    """
    if isinstance(node, dict):
        if "error" in node:
            yield path or "(root)", str(node["error"])
            return
        for k, v in node.items():
            if k == "errors" and isinstance(v, list):
                for msg in v:
                    yield f"{path}.errors" if path else "errors", str(msg)
                continue
            yield from failures(v, f"{path}.{k}" if path else k)
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from failures(value, f"{path}[{index}]")


def section_status(section):
    if isinstance(section, dict) and "error" in section:
        return "error"
    if next(failures(section), None) is not None:
        return "partial"
    return "ok"
