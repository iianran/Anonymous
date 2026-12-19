from typing import Dict, List, Optional


def find_node_by_line(graph: Dict, line: int, hint: str = "",
                      hint_fallback: bool = False) -> Optional[int]:
    for node in graph.get("nodes", []):
        label = node.get("label", "")
        if label.startswith(f"{line}_"):
            if hint and hint.lower() in label.lower():
                return node["id"]
            if not hint:
                return node["id"]
    if hint_fallback:
        for node in graph.get("nodes", []):
            if node.get("label", "").startswith(f"{line}_"):
                return node["id"]
    return None


def get_node_label(graph: Dict, node_id: int) -> str:
    for node in graph.get("nodes", []):
        if node["id"] == node_id:
            return node.get("label", "")
    return ""


def extract_line(label: str) -> int:
    try:
        return int(label.split("_")[0])
    except (ValueError, IndexError):
        return 0


def extract_code(label: str) -> str:
    parts = label.split("_", 1)
    return parts[1] if len(parts) > 1 else label


def comesfrom_index(dfg: Dict) -> Dict:
    idx: Dict = {}
    for edge in dfg.get("links", []):
        if edge.get("dataflow_type") == "comesFrom":
            idx.setdefault(edge["target"], []).append(
                (edge["source"], edge.get("used_def", "")))
    return idx


def trace_dfg_sources(dfg: Dict, start_id: int, max_depth: int = 5) -> List[str]:
    incoming = comesfrom_index(dfg)

    sources = []
    visited = set()
    queue = [(start_id, 0)]

    while queue and len(sources) < 8:
        node_id, depth = queue.pop(0)
        if node_id in visited or depth > max_depth:
            continue
        visited.add(node_id)

        label = get_node_label(dfg, node_id)
        if label:
            sources.append(label)

        for src_id, _ in incoming.get(node_id, ()):
            if src_id not in visited:
                queue.append((src_id, depth + 1))

    return sources
