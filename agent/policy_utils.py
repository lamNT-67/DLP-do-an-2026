import re


def _policy_list(record, field):
    values = record.get(field)
    if not isinstance(values, list):
        raise ValueError("Expected a policy list field.")
    return values


def _policy_strings(record, field):
    values = _policy_list(record, field)
    if not all(isinstance(value, str) and value.strip() for value in values):
        raise ValueError("Expected nonempty policy strings.")
    return list(values)


def _policy_id(value, *, from_pdo=False):
    # The endpoint casts policy_id explicitly. Nested IDs are fetched from PDO.
    if from_pdo and isinstance(value, str) and re.fullmatch(r"[1-9][0-9]{0,9}", value):
        value = int(value)
    if type(value) is not int or not 0 < value <= 2**31 - 1:
        raise ValueError("Expected a positive SQL INT policy identifier.")
    return value


def _policy_file_type(record):
    if (not isinstance(record, dict)
            or not isinstance(record.get("extension"), str) or not record["extension"].strip()
            or record.get("category") not in ("DOCUMENT", "ARCHIVE", "IMAGE", "EXECUTABLE", "OTHER")
            or type(record.get("always_block_regardless_content")) is not bool):
        raise ValueError("Invalid policy file type.")
    return {
        "id": _policy_id(record.get("id"), from_pdo=True),
        "extension": record["extension"], "category": record["category"],
        "always_block_regardless_content": record["always_block_regardless_content"],
    }


def _policy_rule(record):
    if (not isinstance(record, dict) or not isinstance(record.get("rule_name"), str)
            or not isinstance(record.get("pattern"), str)
            or record.get("rule_type") not in ("REGEX", "DICTIONARY")
            or record.get("category") not in ("PII", "FINANCE", "INTERNAL_DOC")
            or record.get("severity") not in ("LOW", "MEDIUM", "HIGH", "CRITICAL")):
        raise ValueError("Invalid policy content rule.")
    return {
        "id": _policy_id(record.get("id"), from_pdo=True),
        **{field: record[field] for field in ("rule_name", "pattern", "rule_type", "category", "severity")},
    }


def parse_applicable_policies(data):
    """Validate one agent policy response and normalize its applicable policy records."""
    if not isinstance(data, dict):
        raise ValueError("Invalid policy response.")
    policies = []
    seen_ids = set()
    for record in _policy_list(data, "applicable_policies"):
        if (not isinstance(record, dict) or not isinstance(record.get("name"), str)
                or record.get("action") not in ("BLOCK", "REPORT_ONLY")):
            raise ValueError("Invalid policy.")
        policy_id = _policy_id(record.get("policy_id"))
        if policy_id in seen_ids:
            raise ValueError("Duplicate policy identifier.")
        seen_ids.add(policy_id)
        exit_points = _policy_strings(record, "exit_points")
        if not exit_points:
            raise ValueError("Expected at least one exit point per policy.")
        policies.append({
            "policy_id": policy_id, "name": record["name"], "action": record["action"],
            "exit_points": exit_points,
            "allowed_files": _policy_strings(record, "allowed_files"),
            "allowed_locations": _policy_strings(record, "allowed_locations"),
            "file_types": [_policy_file_type(item) for item in _policy_list(record, "file_types")],
            "content_rules": [_policy_rule(item) for item in _policy_list(record, "content_rules")],
        })
    return policies


def get_policies_for_exit_point(applicable_policies, exit_point_type):
    return [p for p in (applicable_policies or []) if exit_point_type in (p.get("exit_points") or [])]


def get_exit_point_status(applicable_policies, exit_point_type):
    matching = get_policies_for_exit_point(applicable_policies, exit_point_type)
    if not matching:
        return {"is_governed": False, "effective_action": "OPEN", "content_rules": [],
                "file_types": [], "policy_ids": [], "allowed_files": [], "allowed_locations": []}

    effective_action = "REPORT_ONLY"
    seen_rule_ids, merged_rules = set(), []
    seen_ext, merged_ft = set(), []
    policy_ids = []
    allowed_files, allowed_locations = [], []

    for p in matching:
        policy_ids.append(p.get("policy_id"))
        if p.get("action") == "BLOCK":
            effective_action = "BLOCK"
        for rule in (p.get("content_rules") or []):
            rid = rule.get("id")
            if rid not in seen_rule_ids:
                seen_rule_ids.add(rid)
                merged_rules.append(rule)
        allowed_files.extend(x for x in (p.get("allowed_files") or []) if x not in allowed_files)
        allowed_locations.extend(x for x in (p.get("allowed_locations") or []) if x not in allowed_locations)
        for ft in (p.get("file_types") or []):
            ext = ft.get("extension")
            if ext not in seen_ext:
                seen_ext.add(ext)
                merged_ft.append(ft)

    return {"is_governed": True, "effective_action": effective_action,
            "content_rules": merged_rules, "file_types": merged_ft, "policy_ids": policy_ids,
            "allowed_files": allowed_files, "allowed_locations": allowed_locations,
            "policies": matching}


def _policy_status(policy):
    return {
        "is_governed": True,
        "effective_action": "BLOCK" if policy.get("action") == "BLOCK" else "REPORT_ONLY",
        "policy_ids": [policy.get("policy_id")],
        **{key: policy.get(key) or [] for key in
           ("content_rules", "file_types", "allowed_files", "allowed_locations")},
    }


def _ordered_policies(policies):
    # Numeric API IDs are unique. Use a stable order even for synthetic IDs.
    return sorted(policies, key=lambda p: str(p.get("policy_id")))


def evaluate_policies(status, evaluate, *, policy_results=None):
    """Return the winning decision and optionally collect each attributed result."""
    policies = status.get("policies")
    if not policies:
        return evaluate(status)

    priority = {"ALLOW": 0, "LOG": 1, "BLOCK": 2}

    def rank(result):
        return priority[result["verdict"]], result.get("reason") != "OUT_OF_SCOPE"

    winner = None
    for policy in _ordered_policies(policies):
        current = _policy_status(policy)
        result = evaluate(current)
        result["policy_id"] = current["policy_ids"][0]
        result["policy_action"] = current["effective_action"]
        if policy_results is not None:
            policy_results.append(result)
        if winner is None or rank(result) > rank(winner):
            winner = result
    return winner


def decision_status(status, result):
    """Keep legacy reporting fallbacks for callers without policy attribution."""
    if "policy_id" not in result:
        return status
    return {"policy_ids": [result["policy_id"]], "effective_action": result["policy_action"]}


def unconditional_block(status, *, file_conditions):
    """Find a BLOCK policy whose conditions the channel-wide fast path can enforce."""
    policies = status.get("policies")
    candidates = map(_policy_status, _ordered_policies(policies)) if policies else [status]
    return next((p for p in candidates if p.get("effective_action") == "BLOCK"
                 and not p.get("content_rules")
                 and (not file_conditions or not any(p.get(key) for key in
                      ("file_types", "allowed_files", "allowed_locations")))), None)


def file_in_scope(file_path, file_types):
    """True neu policy khong gioi han loai file, hoac file thuoc mot loai file cua policy."""
    if not file_types:
        return True
    if not file_path or "." not in file_path:
        return False
    ext = file_path.rsplit(".", 1)[-1].lower()
    return any(str(ft.get("extension", "")).lstrip(".").lower() == ext for ft in file_types)

def file_always_blocked(file_path, file_types):
    if not file_path or "." not in file_path:
        return False
    ext = file_path.rsplit(".", 1)[-1].lower()
    return any(str(ft.get("extension", "")).lstrip(".").lower() == ext and ft.get("always_block_regardless_content")
               for ft in file_types)
