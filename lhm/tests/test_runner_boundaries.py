import ast
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / "src/lhm"
FORBIDDEN = {
    "subprocess.run",
    "subprocess.Popen",
    "subprocess.check_call",
    "subprocess.check_output",
    "os.system",
}


def _violations(tree: ast.Module, path: str) -> list[str]:
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                if item.name in {"os", "subprocess"}:
                    aliases[item.asname or item.name] = item.name
        elif isinstance(node, ast.ImportFrom):
            for item in node.names:
                name = f"{node.module}.{item.name}"
                if name in FORBIDDEN or item.name == "exec_fn":
                    aliases[item.asname or item.name] = name

    errors = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name):
            name = aliases.get(func.id, func.id)
        elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
            module = func.value.id
            name = f"{aliases.get(module, module)}.{func.attr}"
        elif isinstance(func, ast.Attribute) and func.attr == "exec_fn":
            name = func.attr
        else:
            continue
        if name in FORBIDDEN or name.split(".")[-1] == "exec_fn":
            errors.append(f"{path}:{node.lineno}: {name}")
        if name == "embed_runner" and node.args:
            # File-backed guards are scanned directly; parse inline Python before embedding.
            script = node.args[0]
            if isinstance(script, ast.Constant) and isinstance(script.value, str):
                errors.extend(_violations(ast.parse(script.value), f"{path}:{node.lineno}:inline"))
    return errors


def test_process_calls_stay_inside_runner() -> None:
    errors = []
    for source in sorted(SOURCE.rglob("*.py")):
        path = source.relative_to(SOURCE).as_posix()
        if path not in {"core/runner.py", "core/runner_process.py"}:
            errors.extend(_violations(ast.parse(source.read_text(encoding="utf-8"), path), path))
    assert not errors, "\n".join(errors)
